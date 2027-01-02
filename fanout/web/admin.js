/* 网页面板的新标签页：节点入站 / 用户管理 / Nginx 与证书 / 系统。
   依赖 app.js 里的 $ / api / esc / toast / copy / fmtBytes。 */

// ---- 小工具 ----

async function postJSON(path, body, server){
  const send = async () => {
    // 界面挂在随机前缀下，请求必须用相对路径（与 app.js 的 api() 一致）
    // server 指定发给哪台 VPS，不给就是当前选中的
    // 网络异常也转成 {error} 返回：调用方普遍只处理 d.error，抛错会被吞掉，
    // 界面零反馈（按钮像没点、disabled 的按钮还永远恢复不了）。
    let r;
    try{
      r = await fetch(path.replace(/^\//, ''), srvOpts({
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(body || {})
      }, server));
    }catch(e){
      return {error: '网络错误：' + String((e && e.message) || e)};
    }
    if(r.status === 401){ location.reload(); return {error: '登录已过期'}; }
    const d = await r.json().catch(() => ({}));
    if(!r.ok && !d.error) return {error: 'HTTP ' + r.status};
    return d;
  };
  let d = await send();
  // v1.7.21：12 小时安全验证过期了：弹一次验证窗，验过了把这次请求重发一遍
  if(d && d.need_unlock && typeof requireUnlock === 'function'){
    if(typeof unlockReset === 'function') unlockReset();
    if(await requireUnlock()) d = await send();
  }
  // v1.8.7 面板先刷新、服务器再重载：可能触发 sing-box 重载的操作成功后
  // 武装 ack，等调用方刷新完列表（loadNodes 完成会立刻 ack）或 1.2 秒
  // 兜底到点，再通知服务器重载。变更请求本身绝不重发。
  if(d && !d.error && sbReloadPath(path)) sbReloadArm(server);
  return d;
}

// ---- v1.8.7 延迟重载 ack ----
// 服务器把重载排队后先回响应；面板刷新完发 ack，服务器立即重载；
// ack 没发到服务器有超时兜底。重载会掐断经本机节点访问面板的连接，
// 所以状态轮询遇到网络错误自动重试，HTTP 错误（401/403 等）不重试。
var sbReloadTimers = {};
var sbReloadWatching = {};
function sbReloadPath(path){
  return /^\/(api\/(nodes|quick|certs|selfsteal|subs)\/|api\/firewall)/.test(path || '')
    && !/\/reality-keypair$/.test(path || '');
}
function sbReloadKey(server){
  return server || ((typeof srvCur !== 'undefined' && srvCur) || 'local');
}
function sbReloadArm(server){
  const key = sbReloadKey(server);
  clearTimeout(sbReloadTimers[key]);
  sbReloadTimers[key] = setTimeout(() => { delete sbReloadTimers[key]; sbReloadAck(server); }, 1200);
}
// 列表刷新完成时调用：不等兜底计时，立刻 ack。
function sbReloadAckNow(){
  const key = sbReloadKey();
  if(!sbReloadTimers[key]) return;
  clearTimeout(sbReloadTimers[key]);
  delete sbReloadTimers[key];
  sbReloadAck();
}
async function sbReloadFetch(path, opts, server){
  let r;
  try{ r = await fetch(path.replace(/^\//, ''), srvOpts(opts, server)); }
  catch(e){ return {netError: true}; }
  const d = await r.json().catch(() => ({}));
  if(!r.ok) return {httpError: r.status, error: d.error || ('HTTP ' + r.status)};
  return d;
}
async function sbReloadAck(server){
  const key = sbReloadKey(server);
  const d = await sbReloadFetch('/api/singbox/reload-ack', {method: 'POST'}, server);
  if(d.httpError) return; // 登录过期/无权限：不重试、不误判断线
  if(d.netError){ sbReloadWatch(server, 0); return; } // ack 可能没送到，服务器超时兜底，照样盯结果
  if(!d.pending && !d.running) return; // 这次操作没排重载
  toast('sing-box 重载中…');
  sbReloadWatch(server, d.generation || 0);
}
function sbReloadWatch(server, generation){
  const key = sbReloadKey(server);
  if(sbReloadWatching[key]) return;
  sbReloadWatching[key] = true;
  const deadline = Date.now() + 30000;
  const poll = async () => {
    const d = await sbReloadFetch('/api/singbox/reload-status', {}, server);
    if(d.httpError){ delete sbReloadWatching[key]; return; }
    if(!d.netError && !d.pending && !d.running && (d.done || 0) >= generation){
      delete sbReloadWatching[key];
      if(d.error) toast('sing-box 重载失败：' + d.error, true);
      return;
    }
    if(Date.now() > deadline){
      delete sbReloadWatching[key];
      toast('sing-box 重载状态确认超时，请手动刷新确认', true);
      return;
    }
    setTimeout(poll, 1000);
  };
  setTimeout(poll, 800);
}

// 一次性 Cloudflare 凭证：从 prefix 开头的几个输入框读出来，随请求发出去，后端用完即删、不保存。
function cfOnceBody(prefix){
  const v = id => { const el = document.getElementById(prefix + id); return el ? el.value.trim() : ''; };
  const out = {};
  if(v('Tok')) out.cf_token = v('Tok');
  if(v('Mail') || v('Key')){ out.cf_email = v('Mail'); out.cf_key = v('Key'); }
  return out;
}
function cfOnceHTML(prefix){
  return '<details class="cfonce" id="' + prefix + 'Once"><summary>临时使用 Cloudflare 凭证（用完即删，不保存）</summary>'
    + '<label class="field"><span>API Token</span><input id="' + prefix + 'Tok" type="password" autocomplete="off" spellcheck="false" placeholder="留空则用已保存的凭证"></label>'
    + '<div class="row2"><label class="field"><span>或：登录邮箱</span><input id="' + prefix + 'Mail" type="text" autocomplete="off" spellcheck="false"></label>'
    + '<label class="field"><span>Global API Key</span><input id="' + prefix + 'Key" type="password" autocomplete="off" spellcheck="false"></label></div>'
    + '<button type="button" id="' + prefix + 'Load">用这个凭证读取域名</button></details>';
}
// 用一次性凭证读域名，填进给定的下拉框
async function cfOnceLoadZones(prefix, selects){
  const body = cfOnceBody(prefix);
  if(!body.cf_token && !body.cf_email) return toast('先填 Token 或 邮箱 + Global Key', true);
  const d = await postJSON('/api/cf/zones', body);
  if(d.error) return toast(d.error, true);
  const opts = (d.zones || []).map(z => '<option>' + esc(z.name || z) + '</option>').join('')
    || '<option value="">这个凭证下没有域名</option>';
  selects.forEach(sel => { const el = $(sel); if(el) el.innerHTML = opts; });
  toast('已读取 ' + (d.zones || []).length + ' 个域名');
}

// CDN/隧道弹窗的凭证选择（v1.5.22）：已保存的命名凭证下拉 + 临时填写。
// 选中命名凭证后读域名、开 CDN/建隧道都用它（cred_id）；临时填写的优先；
// 两者都没有时调用方先报“先选一个凭证”。
function cfSavedCredOptionsHTML(named){
  return named.map(c => '<option value="' + esc(c.id) + '">' + esc(c.name) + '（' + esc(c.kind === 'global' ? 'Global Key' : 'Token') + ' · ' + esc(c.hint || '') + '）</option>').join('');
}
function cfSavedCredSelectHTML(prefix){
  const named = ((typeof infraState !== 'undefined' && infraState.cfCreds && infraState.cfCreds.creds) || []);
  return '<label class="field"><span>选择已保存的凭证</span><select id="' + prefix + 'Cred">'
    + (named.length ? cfSavedCredOptionsHTML(named) : '<option value="">还没有已保存的凭证</option>')
    + '</select></label>';
}
// v1.7.70：CF 管理弹窗顶部栏的凭证选择器（紧凑一行，不要字段标题）。
// 没有已保存凭证时返回空串，顶部栏只留标题与关闭按钮，空状态提示仍在 #cfmbody。
function cfmHeadCredHTML(){
  const named = ((typeof infraState !== 'undefined' && infraState.cfCreds && infraState.cfCreds.creds) || []);
  if(!named.length) return '';
  return '<select id="cfmCred" class="cfmcred-sel" title="选择已保存的凭证" aria-label="选择已保存的凭证">'
    + cfSavedCredOptionsHTML(named) + '</select>';
}
function cfSavedCredVal(prefix){
  const el = document.getElementById(prefix + 'Cred');
  return el ? (el.value || '') : '';
}
// 发请求时的凭证字段：临时填写的优先（填了就用它），否则用选中的已保存凭证；
// 两者都没有返回 null，调用方先报“先选一个凭证”。
function cfCredRequestBody(prefix){
  const once = cfOnceBody(prefix);
  if(once.cf_token || once.cf_email) return once;
  const id = cfSavedCredVal(prefix);
  if(id) return {cred_id: id};
  return null;
}
// 用选中的凭证（或临时填写的）读域名，填进给定的下拉框；quiet 时不弹“已读取”提示。
async function cfCredLoadZones(prefix, selects, quiet){
  const body = cfCredRequestBody(prefix);
  if(!body) return toast('先选一个凭证', true);
  const d = await postJSON('/api/cf/zones', body);
  if(d.error) return toast(d.error, true);
  const opts = (d.zones || []).map(z => '<option>' + esc(z.name || z) + '</option>').join('')
    || '<option value="">这个凭证下没有域名</option>';
  selects.forEach(sel => { const el = $(sel); if(el) el.innerHTML = opts; });
  if(!quiet) toast('已读取 ' + (d.zones || []).length + ' 个域名');
}
function clearCFOnce(prefix){
  ['Tok', 'Mail', 'Key'].forEach(k => { const el = document.getElementById(prefix + k); if(el) el.value = ''; });
}

// 用户限速 / 流量摘要（数据来自 app.js 的 users）
function userLimitOf(name){
  const list = (typeof users !== 'undefined' && users && users.users) || [];
  return list.find(x => x.name === name);
}
function userLimitText(name){
  const u = userLimitOf(name);
  if(!u) return '';
  const sp = u.speed ? ('限速 ' + u.speed.text) : '不限速';
  const tr = u.traffic && u.traffic.enabled
    ? ('流量 ' + fmtBytes(u.period_total) + ' / ' + fmtBytes(u.traffic.limit_bytes))
    : ('已用 ' + fmtBytes(u.total) + ' · 不限量');
  const exp = u.expired ? '已过期' : (u.expire_at ? ('到期 ' + u.expire_at + ' 剩 ' + u.days_left + ' 天') : '');
  const ip = u.ip_limit ? ('设备连接数量上限 ' + u.ip_limit) : '';
  return [sp, tr, exp, ip].filter(Boolean).join(' · ');
}

function tag(cls, text){ return '<span class="badge ' + cls + '">' + esc(text) + '</span>'; }
function onoff(v, yes, no){ return v ? tag('ok', yes || '已开启') : tag('', no || '未开启'); }
function measured(n){
  if(n === undefined || n === null) return '—';
  return fmtBytes(n);
}
function shortDate(s){ return (s || '').slice(0, 16).replace('T', ' '); }

// 确认弹窗（v1.5.18）：原生 window.confirm 在手机浅色模式下是白底，
// 改成面板自己的深色弹窗（复用 .modal/.sheet，与续期弹窗同款尺寸逻辑）。
// 返回 Promise<boolean>，调用处必须 await；漏 await 会导致不经确认直接执行。
// 没有弹窗 DOM 时（极少数情况下）回退原生 confirm。
let cfResolve = null;
function confirmBox(text, compact){
  const box = $('#confirmbox');
  const txt = $('#cfText');
  if(!box || !txt) return Promise.resolve(window.confirm(text));
  txt.textContent = text;
  // v1.5.19：删除入站的确认框改小（compact 版），别占满手机屏幕。
  if(box.classList) box.classList.toggle('compact', !!compact);
  openModal('confirmbox');
  return new Promise(res => { cfResolve = res; });
}
function cfDone(val){
  closeModal('confirmbox');
  const box = $('#confirmbox');
  if(box && box.classList) box.classList.remove('compact');
  if(cfResolve){ const r = cfResolve; cfResolve = null; r(val); }
}

// 输入弹窗（v1.5.23）：最后一处原生 window.prompt（改凭证名）换成面板自己的
// 深色弹窗，做法与 confirmBox 相同：复用 .modal/.sheet；确定返回输入框的值，
// 取消返回 null；没有弹窗 DOM 时回退原生 prompt。
let pfResolve = null;
function promptBox(text, defVal){
  const box = $('#promptbox');
  const txt = $('#pfText');
  const input = $('#pfInput');
  if(!box || !txt || !input) return Promise.resolve(window.prompt(text, defVal));
  txt.textContent = text;
  input.value = defVal || '';
  openModal('promptbox');
  // 打开后聚焦并全选，方便直接改名字（手机上弹键盘）。
  setTimeout(() => { try{ input.focus(); input.select(); }catch(e){} }, 50);
  return new Promise(res => { pfResolve = res; });
}
function pfDone(val){
  closeModal('promptbox');
  if(pfResolve){ const r = pfResolve; pfResolve = null; r(val); }
}

// ---- 深色下拉（v1.5.19）：原生 <select> 的弹出列表在手机浏览器上是白底，
// color-scheme: dark 在部分浏览器上不生效。改成面板自己的深色下拉：
// 原生 select 藏起来（值与 change 事件逻辑全部保留），按钮 + 深色菜单取而代之。
// 菜单打开时才按 select 当前的 options 现做，选项动态重建也不怕过期；
// 选项重建（innerHTML）与弹窗打开时自动同步按钮文案。
var dselMenu = null;   // 共享的菜单容器（挂在 body 上，免得被弹窗的 overflow 裁掉）
var dselFor = null;    // 当前打开的菜单属于哪个 select

function dselLabel(sel){
  if(!sel || !sel.options) return '';
  for(let i = 0; i < sel.options.length; i++){
    if(sel.options[i].selected) return sel.options[i].textContent;
  }
  return sel.options.length ? sel.options[0].textContent : '';
}
function dselSync(sel){
  if(!sel || !sel._dselBtn || !sel._dselTxt) return;
  sel._dselTxt.textContent = dselLabel(sel);
  sel._dselBtn.disabled = !!sel.disabled;
}
function dselSyncAll(root){
  const scope = root || (typeof document !== 'undefined' ? document : null);
  if(!scope || typeof scope.querySelectorAll !== 'function') return;
  const list = scope.querySelectorAll('select');
  for(let i = 0; i < list.length; i++){ dselEnhance(list[i]); dselSync(list[i]); }
}
function dselFireChange(sel){
  if(typeof Event !== 'undefined' && typeof sel.dispatchEvent === 'function'){
    sel.dispatchEvent(new Event('change', {bubbles: true}));
  } else if(typeof sel.onchange === 'function'){
    sel.onchange();
  }
}
function dselClose(){
  if(dselMenu && typeof dselMenu.remove === 'function') dselMenu.remove();
  dselMenu = null; dselFor = null;
}
function dselOpen(sel){
  dselClose();
  if(!sel || sel.disabled || typeof document === 'undefined') return;
  const menu = document.createElement('div');
  menu.id = 'dselMenu';
  menu.className = 'dsel-menu';
  const opts = sel.options || [];
  for(let i = 0; i < opts.length; i++){
    (function(o){
      const item = document.createElement('div');
      item.className = 'dsel-opt' + (o.selected ? ' sel' : '') + (o.disabled ? ' dis' : '');
      item.textContent = o.textContent;
      item.onclick = function(ev){
        if(o.disabled) return;
        if(ev && ev.stopPropagation) ev.stopPropagation();
        sel.value = o.value;
        dselFireChange(sel);
        dselSync(sel);
        dselClose();
      };
      menu.appendChild(item);
    })(opts[i]);
  }
  document.body.appendChild(menu);
  // 定位到按钮下方；快到底部时往上翻。没有 getBoundingClientRect（测试桩）就贴着顶部放。
  const btn = sel._dselBtn;
  if(btn && btn.getBoundingClientRect && menu.getBoundingClientRect && menu.style){
    const r = btn.getBoundingClientRect();
    const mh = menu.getBoundingClientRect().height || 200;
    const vh = (typeof window !== 'undefined' && window.innerHeight) || 800;
    let top = r.bottom + 2;
    if(top + mh > vh - 8) top = Math.max(8, r.top - mh - 2);
    menu.style.top = top + 'px';
    menu.style.left = Math.max(8, r.left) + 'px';
    menu.style.width = Math.max(r.width, 160) + 'px';
  }
  dselMenu = menu; dselFor = sel;
}
function dselEnhance(sel){
  if(!sel || sel._dselBtn || sel.tagName !== 'SELECT') return;
  if(typeof document === 'undefined' || !sel.parentNode) return;
  // 把 select 自己的行内样式挪到外层容器上（比如 flex:1），免得布局变掉。
  const wrap = document.createElement('span');
  wrap.className = 'dsel';
  if(sel.getAttribute && sel.getAttribute('style') && wrap.setAttribute){
    wrap.setAttribute('style', sel.getAttribute('style'));
  }
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(sel);
  if(sel.classList) sel.classList.add('dsel-hidden');
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'dsel-btn';
  const txt = document.createElement('span');
  txt.className = 'dsel-txt';
  const arrow = document.createElement('span');
  arrow.className = 'dsel-arrow';
  arrow.textContent = '▾';
  btn.appendChild(txt);
  btn.appendChild(arrow);
  btn.onclick = function(ev){
    if(ev && ev.stopPropagation) ev.stopPropagation();
    if(sel.disabled) return;
    if(dselFor === sel){ dselClose(); return; }
    dselSync(sel);
    dselOpen(sel);
  };
  wrap.appendChild(btn);
  sel._dselBtn = btn;
  sel._dselTxt = txt;
  dselSync(sel);
  // 选项是 JS 动态重建的（innerHTML）：选项一变就同步按钮文案。
  if(typeof MutationObserver !== 'undefined'){
    const ob = new MutationObserver(function(){ dselSync(sel); });
    ob.observe(sel, {childList: true, attributes: true, attributeFilter: ['disabled']});
  }
}
// 面板里所有原生 select 都换成深色下拉（含之后动态加进来的：
// 节点面板重建、隧道向导等都会往 DOM 里插 select）。
// 注意顺序：先挂 MutationObserver 再同步增强——同步增强万一在某个 select
// 上抛错，observer 也已经挂上，后加的 select 仍能被异步补上。
function dselEnhanceAll(){
  if(typeof document === 'undefined') return;
  if(typeof MutationObserver !== 'undefined' && document.body){
    const ob = new MutationObserver(function(muts){
      for(const m of muts){
        for(const n of (m.addedNodes || [])){
          if(!n) continue;
          if(n.tagName === 'SELECT') dselEnhance(n);
          else if(n.querySelectorAll) dselSyncAll(n);
        }
      }
    });
    ob.observe(document.body, {childList: true, subtree: true});
  }
  dselSyncAll(document);
}
// 点菜单外面、滚屏、改尺寸都收起菜单（Esc 在 app.js 的 keydown 里处理）。
if(typeof document !== 'undefined' && document.addEventListener){
  document.addEventListener('click', function(e){
    if(!dselMenu) return;
    const t = e.target;
    if(t && t.closest && (t.closest('#dselMenu') || t.closest('.dsel-btn'))) return;
    dselClose();
  });
}
if(typeof window !== 'undefined' && window.addEventListener){
  window.addEventListener('scroll', function(){ dselClose(); }, true);
  window.addEventListener('resize', function(){ dselClose(); });
}

// ---- 标签页 ----

const PANES = ['tunnels', 'nodes', 'subs', 'rules', 'infra', 'system'];
let curTab = '';

function switchTab(name, push){
  if(!PANES.includes(name)) name = 'tunnels';
  curTab = name;
  document.querySelectorAll('.tabs button').forEach(b => {
    b.classList.toggle('on', b.dataset.tab === name);
  });
  document.querySelectorAll('.pane').forEach(p => {
    p.classList.toggle('on', p.id === 'pane-' + name);
  });
  try{ localStorage.setItem('fanout-tab', name); }catch(e){}
  if(push !== false){ window.scrollTo({top:0, behavior:'instant'}); }
  loadPane(name);
}

document.addEventListener('click', e => {
  const t = e.target.closest('.tabs button');
  if(t) switchTab(t.dataset.tab);
});

function loadPane(name){
  if(name === 'nodes'){ loadNodes(); loadWarp(true); loadTsubasa(true); }
  if(name === 'subs') loadSubs();
  if(name === 'infra') loadInfra();
  if(name === 'system'){ loadSystem(); }
}

// 轮询里顺手刷新当前标签页，但别把用户正在填的表单冲掉
let tick = 0;
function onPollTick(){
  tick++;
  const modalOpen = document.querySelector('.modal.open');
  // 节点面板开着也要刷新：cf隧道换域名后面板里的域名和链接跟着变
  if(modalOpen){
    if(modalOpen.id === 'nodesheet' && nodeCur && nodeCur.quick && tick % 3 === 0) loadNodes(true);
    return;
  }
  // poll 每 3 秒一次；节点要读 nft 和证书目录，别跟着每 3 秒跑一遍
  if(curTab === 'nodes' && tick % 4 === 0) loadNodes(true);
  if(curTab === 'subs' && tick % 3 === 0) loadSubs(true);
  if(curTab === 'system' && tick % 5 === 0) loadSystem(true);
  if(curTab === 'tunnels' && tick % 5 === 0) loadNodes(true);
}

// ================= 节点入站 =================

var nodesState = {nodes: [], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: ''};
var nodeCur = null;

// 每份 per-VPS 缓存记着它是从哪台 VPS 读回来的。切 VPS 时整组标成 SRV_STALE，
// 读回来之前按「没有数据」处理：绝不能拿上一台的入站 / 证书去建东西。
var SRV_STALE = '\u0000srv';
var srvData = {nodes: '', subs: '', infra: '', system: '', selfsteal: '', warp: '', tsubasa: ''};

// 列表位置先放一句话，不要留着上一台的内容。
function srvPaneMsg(id, text){
  const el = $('#' + id);
  if(el) el.innerHTML = '<div class="empty small">' + esc(text) + '</div>';
}

// 切 VPS：把和 VPS 绑定的缓存全部作废，当前页先用「读取中」重画。
// 面板级的 Cloudflare 凭证（infraState.cfCreds）只存主面板、每台共用，保留。
function srvDropCaches(){
  const tab = (typeof curTab !== 'undefined') ? curTab : '';
  nodesState = {nodes: [], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: ''};
  nodeCur = null;
  ssState = null;
  warpState = [];
  tsubasaState = null;
  subsState = {subs: [], nodes: []};
  const cfCreds = (infraState && infraState.cfCreds) || {};
  infraState = {status: {}, sub_domain: '', sub_port: '', sites: [], certs: [], zones: [], cf: {}, cfCreds: cfCreds, autoRenew: {enabled: true}};
  sysState = null;
  xState = {users: [], servers: []};
  srvData = {nodes: SRV_STALE, subs: SRV_STALE, infra: SRV_STALE, system: SRV_STALE, selfsteal: SRV_STALE, warp: SRV_STALE, tsubasa: SRV_STALE};
  if(typeof srvClearView === 'function') srvClearView();
  if(tab === 'nodes'){
    srvPaneMsg('nodes', '读取中…'); srvPaneMsg('quicknodes', '读取中…'); srvPaneMsg('warpnodes', '读取中…'); srvPaneMsg('tsubasanode', '读取中…');
    if($('#ncount')) $('#ncount').textContent = '';
    if($('#qcount')) $('#qcount').textContent = '';
    if($('#wcount')) $('#wcount').textContent = '';
    if($('#tcount')) $('#tcount').textContent = '';
  }else if(tab === 'subs'){
    srvPaneMsg('subs', '读取中…');
    if($('#scount')) $('#scount').textContent = '';
  }else if(tab === 'system'){
    srvPaneMsg('sysinfo', '读取中…'); srvPaneMsg('services', '读取中…'); srvPaneMsg('firewall', '读取中…');
    srvPaneMsg('oplog', '');
    if($('#fwcount')) $('#fwcount').textContent = '';
  }else if(tab === 'infra'){
    srvPaneMsg('ngxstatus', '读取中…'); srvPaneMsg('certs', '读取中…'); srvPaneMsg('ngxsites', ''); srvPaneMsg('cfbox', '');
    if($('#certcount')) $('#certcount').textContent = '';
  }
}

async function loadNodes(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/nodes');
    if(srvStale(gen)) return;
    if(d.error){ nodesFailed(d.error, quiet); return; }
    nodesState = d;
    srvData.nodes = srvCur;
    renderNodes();
    // v1.8.7：列表已刷新成新状态，立刻 ack 让服务器重载 sing-box
    if(typeof sbReloadAckNow === 'function') sbReloadAckNow();
    if(nodeCur && $('#nodesheet').classList.contains('open')){
      // 面板开着时只更新标题上的状态，别重建表单
      const n = (d.nodes || []).find(x => x.file === nodeCur.file);
      if(n) nodeCur = Object.assign(nodeCur, {quick_on: n.quick_on, quick_domain: n.quick_domain,
        quick_last_fail: n.quick_last_fail,
        port_ok: n.port_ok, cdn_domains: n.cdn_domains, links: n.links, hop_on: n.hop_on, hop_range: n.hop_range, obfs_on: n.obfs_on, obfs_type: n.obfs_type,
        allowed_provinces: n.allowed_provinces, province_limit_block: n.province_limit_block, trusted_rules: n.trusted_rules});
      if(n && $('#nQuickDom')) $('#nQuickDom').textContent = n.quick_domain || '还没有分配域名';
      if(n && $('#nQuickFail')) $('#nQuickFail').textContent = n.quick_last_fail || '';
      if(n && $('#nLinks')) $('#nLinks').textContent = (n.links || []).join('\n') || '（还没有链接文件）';
    }
  }catch(e){ nodesFailed(String((e && e.message) || e), quiet); }
}

// 读节点失败：手上没有当前 VPS 的入站时，把原因写在列表位置，
// 别让「读取中…」一直转（切到一台离线的 VPS 就是这样）。
function nodesFailed(msg, quiet){
  if(!quiet) toast(msg || '读取节点失败', true);
  // 只在「刚切过 VPS、还没有新 VPS 的入站」时把原因写到列表位置；
  // 已经有数据就当是一次抖动，留着旧列表不动。
  if(srvData.nodes !== SRV_STALE) return;
  nodesState = {nodes: [], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: '', err: msg || '读取节点失败'};
  srvData.nodes = srvCur;
  renderNodes();
}

function nodeBadges(n){
  const out = [];
  const okT = n.port_ok && n.port_ok.tcp;
  const okU = n.port_ok && n.port_ok.udp;
  const need = (n.kind === 'hysteria2' || n.kind === 'tuic' || n.kind === 'wireguard' || n.transport === 'quic') ? 'udp'
    : (n.kind === 'xhttp-udp-tls' || n.kind === 'naiveproxy') ? 'both' : 'tcp';
  if(need === 'both') out.push((okT && okU) ? tag('ok', 'TCP/UDP 已放行') : tag('bad', '端口未放行'));
  else if(need === 'udp') out.push(okU ? tag('ok', 'UDP 已放行') : tag('bad', 'UDP 未放行'));
  else out.push(okT ? tag('ok', 'TCP 已放行') : tag('bad', '端口未放行'));
  if(n.quick) out.push(tag(n.quick_on ? 'ok' : '', n.quick_on ? '隧道运行中' : '隧道已停止'));
  if((n.cdn_domains || []).length) out.push(tag('acc', 'CDN'));
  if(n.ip_limit) out.push(tag('acc', '节点设备连接数量上限 ' + n.ip_limit));
  if((n.allowed_provinces || []).length){
    const pv = n.allowed_provinces;
    out.push(tag('acc', '仅 ' + pv[0] + (pv.length > 1 ? '等' + pv.length + '省' : '')));
  }
  if(n.enc_on) out.push(tag('acc', 'VLESS 加密'));
  if(n.hop_on) out.push(tag('acc', '端口跳跃' + (n.hop_range ? ' ' + n.hop_range : '')));
  if(n.obfs_on) out.push(tag('acc', hy2ObfsName(n.obfs_type) + ' 混淆'));
  if(n.tls && !n.reality) out.push(tag('', 'TLS'));
  if(n.reality) out.push(tag('warn', n.self_steal
    ? ('Reality 偷自己' + (n.self_steal_mode === 'sni' ? ' · SNI分流' : ''))
    : 'Reality'));
  return out.join('');
}

function renderNodes(){
  const box = $('#nodes');
  if(srvData.nodes === SRV_STALE){ // 刚切过来，新 VPS 的入站还没读回来
    $('#ncount').textContent = '';
    $('#qcount').textContent = '';
    srvPaneMsg('nodes', '读取中…');
    srvPaneMsg('quicknodes', '读取中…');
    return;
  }
  const all = nodesState.nodes || [];
  if(nodesState.err && !all.length){ // 当前 VPS 的入站没读到（离线 / 面板未运行）
    $('#ncount').textContent = '';
    $('#qcount').textContent = '';
    srvPaneMsg('nodes', '读取失败：' + nodesState.err);
    srvPaneMsg('quicknodes', '');
    return;
  }
  // cf隧道是专用入站，单独一栏，不和普通节点混在一起
  const list = all.filter(n => !n.quick);
  const quick = all.filter(n => n.quick);
  $('#ncount').textContent = list.length + ' 个';
  $('#qcount').textContent = quick.length + ' 个';
  $('#quicknodes').innerHTML = quick.map(nodeCardHTML).join('')
    || '<div class="empty small">还没有 cf 隧道。</div>';
  if(!list.length){
    box.innerHTML = '<div class="empty small">还没有入站。点右上角「添加入站」建一个。</div>';
    return;
  }
  box.innerHTML = list.map(nodeCardHTML).join('');
}

// 卡片上的限速/流量摘要：一个用户直接写，多个用户按用户名分开
// 到量被移出这个入站的用户（入站里已经没有，但网页要能看到并解除）
function nodeOffUsers(n){
  const list = (typeof users !== 'undefined' && users && users.users) || [];
  const have = new Set((n.users || []).map(u => u.name));
  return list.filter(u => u.missing && (u.disabled_in || []).includes(n.tag) && !have.has(u.name)).map(u => u.name);
}

function nodeLimitText(n){
  // WireGuard 没有 auth_user，限速/流量对它不生效，卡片上不显示免得误以为限住了。
  if(n.kind === 'wireguard') return '';
  const names = (n.users || []).map(u => u.name).filter(Boolean).concat(nodeOffUsers(n));
  const one = name => {
    const u = userLimitOf(name);
    if(!u) return '';
    const out = [];
    if(u.speed) out.push('限速 ' + String(u.speed.text || u.speed.speed).replace(/（.*$/, ''));
    if(u.traffic && u.traffic.enabled) out.push('流量 ' + fmtBytes(u.period_total) + '/' + fmtBytes(u.traffic.limit_bytes));
    if(u.missing) out.push('已停用');
    return out.join(' ');
  };
  if(!names.length) return '';
  if(names.length === 1){ const t = one(names[0]); return t ? ' · ' + t : ''; }
  const parts = names.map(x => { const t = one(x); return t ? x + ' ' + t : ''; }).filter(Boolean);
  return parts.length ? ' · ' + parts.join('；') : '';
}

function certKindLabel(k){
  return k === 'self' ? '自签' : k === 'domain' ? '域名' : k === 'ip' ? 'IP' : '';
}
// v1.7.63：自签证书双向指纹展示 / 导出（整证 SHA256 + SPKI Base64 SHA256）。
// c 可以是 /api/certs 的证书、节点详情里的 cert_* 字段或添加节点里的自签证书选项。
function certFpFields(c){
  if(!c) return null;
  const colon = c.sha256_colon || c.cert_sha256_colon || '';
  const hex = c.sha256 || c.cert_sha256 || '';
  const pin = c.pin_sha256 || c.cert_pin_sha256 || (colon ? colon.replace(/:/g, '%3A') : '');
  const spki = c.spki_sha256 || c.cert_spki_sha256 || '';
  if(!colon && !hex && !pin && !spki) return null;
  return { colon: colon || hex, hex: hex || colon.replace(/:/g, '').toLowerCase(), pin, spki };
}
function certFpHtml(c, title){
  const f = certFpFields(c);
  if(!f || (!f.colon && !f.spki)) return '';
  let h = '<div class="certfp"><div class="fplabel">' + esc(title || '自签证书 SHA256 指纹') + '</div>';
  if(f.colon) h += '<div class="fpval">' + esc(f.colon) + '</div>';
  h += '<div class="fpbtns">';
  if(f.colon) h += '<button type="button" data-copy="' + esc(f.colon) + '">复制 SHA256</button>';
  if(f.pin) h += '<button type="button" data-copy="' + esc(f.pin) + '">复制 pinSHA256</button>';
  if(f.hex) h += '<button type="button" data-copy="' + esc(f.hex) + '">复制 fingerprint</button>';
  if(f.spki) h += '<button type="button" title="certificate_public_key_sha256" data-copy="' + esc(f.spki) + '">复制 SPKI</button>';
  h += '</div></div>';
  return h;
}
function certFpHintHtml(text){
  return '<div class="certfp"><div class="fphint">' + esc(text) + '</div></div>';
}
// 解绑按入站的 TLS 类型定（nodes.go nodeKindInfos 的 TLS 列）：
// domain 类（xhttp-udp-tls / naiveproxy）TLS 是强制的、创建时就必须有域名证书，
// 解绑会让入站没 TLS 可用，后端会拒绝，前端也不给解绑按钮；
// vless-tcp-tls / hysteria2 / TUIC / AnyTLS 支持自签，解绑恢复成共享自签证书。
function nodeCertCanUnbind(n){
  return !['xhttp-udp-tls', 'naiveproxy'].includes(n.kind);
}
function nodeCertUnbindText(n){
  if(['hysteria2', 'tuic', 'anytls', 'vless-tcp-tls'].includes(n.kind)) return '解绑证书？将恢复成共享自签证书。';
  return '解绑证书？将移除 TLS，回到明文。';
}
// 当前打开的入站管理弹窗的证书可选列表（GET /api/nodes/cert-options 的返回）
var nodeCertOpts = null;
var nodeCertFile = '';
function nodeCertDaysText(){
  const cur = nodeCertOpts && nodeCertOpts.current;
  if(!cur || cur.days === undefined || cur.days === null) return '';
  return ' · 剩 ' + cur.days + ' 天';
}

function nodeCardHTML(n){
  {
    const users = (n.users || []).length;
    const quick = n.quick ? (' · 隧道域名 ' + (n.quick_domain || '未分配')) : '';
    return '<div class="card" data-file="' + esc(n.file) + '">'
      + '<div class="top"><span class="name">' + esc(n.tag) + '</span>'
      + '<span class="badge">' + esc(n.protocol) + '</span>'
      + '<span class="badge acc">:' + (n.public_port || n.port) + '</span></div>'
      + '<div class="sub">' + (n.remark ? esc(n.remark) + ' · ' : '') + users + ' 个用户' + esc(nodeLimitText(n)) + esc(quick) + '</div>'
      + '<div class="nrow"><div class="nbadges">' + nodeBadges(n) + '</div>'
      + '<div class="nacts">'
      + '<button data-nact="manage">管理</button>'
      + '<button data-nact="links">链接</button>'
      + '<button data-nact="config">配置</button>'
      + '<button data-nact="log">日志</button>'
      + '</div></div></div>';
  }
}

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-nact]');
  if(!btn) return;
  const card = btn.closest('[data-file]');
  if(!card) return;
  const file = card.dataset.file;
  const act = btn.dataset.nact;
  if(act === 'manage') return openNodeSheet(file);
  if(act === 'links') return showNodeLinks(file);
  if(act === 'config') return showNodeConfig(file);
  if(act === 'log'){
    const n = ((nodesState && nodesState.nodes) || []).find(x => x.file === file);
    return openConnLog({kind: 'node', file, title: (n && n.tag) || file});
  }
});

// ================= 连接日志（v1.8.9，/api/connlog） =================
// 节点卡片「日志」与已放行端口「管理端口」标题栏右侧「日志」共用一个弹窗 #connlogbox：
// 开关、刷新、清空、按 IP 过滤；「连接」/「拒绝/丢弃」两页各读各的文件（后端
// view=conn|deny，拒绝类事件——拒绝/踢出/丢弃/认证失败/握手失败/到期/超流量——单独存
// .deny.log，不会被大量连接行挤掉），日志新的在前、等宽、自动换行不横向滚动、北京时间。
// 「汇总」页读 /api/connlog/summary：最近 24 小时各类事件数、来源 IP 前 10、按来源地计数。
// 每份日志最多 1 MiB，超了自动丢最旧的一半。
var connLogCur = null;
var connLogSeq = 0;
function connLogQS(t){
  return t.kind === 'port'
    ? 'kind=port&port=' + encodeURIComponent(t.port)
    : 'kind=node&file=' + encodeURIComponent(t.file);
}
function connLogTargetBody(t){
  return t.kind === 'port' ? {kind: 'port', port: Number(t.port)} : {kind: 'node', file: t.file};
}
function connLogSizeText(size, max){
  const kb = n => (Number(n || 0) / 1024).toFixed(Number(n || 0) >= 102400 ? 0 : 1) + ' KB';
  return '已用 ' + kb(size) + ' / ' + kb(max || 1048576) + '（满了自动丢掉最旧的一半）';
}
// 弹窗不放长说明与标签图例（用户要求去掉），只在有问题时给一行短警告：
// 节点 = sing-box 日志级别 / 读不到日志；端口 = 没有 nft / 规则提交失败 / 读不到 conntrack。
// 来源未还原（CF 边缘 / 回环）由后端在日志行尾追加 ⚠ 说明。
function connLogWarnText(t, d){
  const k = (d && d.kernel) || {};
  if(t.kind === 'port'){
    const parts = [];
    if(k.note) parts.push(k.note);
    if(d && d.udp_supported === false) parts.push('本机读不到 conntrack，断开只记 TCP');
    return parts.length ? '⚠ ' + parts.join('；') : '';
  }
  const parts = [];
  if(k.warn) parts.push(k.warn);
  if(k.mode === 'none' && k.note) parts.push(k.note);
  return parts.length ? '⚠ ' + parts.join('；') : '';
}
var connLogView = 'conn'; // conn = 连接记录；deny = 拒绝/丢弃；sum = 24 小时汇总
function connLogBodyHTML(t){
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0">'
    + '<label class="chk clogon"><input type="checkbox" id="clogOn"> 记录连接日志</label>'
    + '<div class="hintline" id="clogStat"></div>'
    + '<div class="hintline clogwarn" id="clogWarn" style="display:none"></div>'
    + '<div class="clogtabs" role="tablist">'
    + '<button type="button" class="clogchip on" id="clogConn" role="tab" aria-selected="true">连接</button>'
    + '<button type="button" class="clogchip" id="clogDeny" role="tab" aria-selected="false">拒绝/丢弃</button>'
    + '<button type="button" class="clogchip" id="clogSum" role="tab" aria-selected="false">汇总</button></div>'
    + '<div class="clogfilter" id="clogFilter"><input id="clogIP" type="text" inputmode="text" autocomplete="off" placeholder="按 IP 过滤（留空显示全部）"></div>'
    + '</div>'
    + '<pre class="clogpre" id="clogLines">读取中…</pre>'
    + '<div class="clogsum" id="clogSumBox" style="display:none"></div>';
}
function renderConnLogLines(d){
  const lines = (d && d.lines) || [];
  const ip = ($('#clogIP').value || '').trim();
  let empty = '还没有记录';
  const deny = connLogView === 'deny';
  if(ip) empty = '没有匹配 ' + ip + ' 的' + (deny ? '拒绝/丢弃' : '') + '记录';
  else if(deny) empty = '没有拒绝/丢弃记录';
  $('#clogLines').textContent = lines.length ? lines.join('\n') : empty;
}
function setConnLogView(v){
  connLogView = (v === 'deny' || v === 'sum') ? v : 'conn';
  for(const [id, key] of [['#clogConn', 'conn'], ['#clogDeny', 'deny'], ['#clogSum', 'sum']]){
    const b = $(id);
    if(b){ b.classList.toggle('on', connLogView === key); b.setAttribute('aria-selected', connLogView === key ? 'true' : 'false'); }
  }
  const sum = connLogView === 'sum';
  // 汇总页：没有 IP 过滤、不能清空，日志区换成汇总
  if($('#clogFilter')) $('#clogFilter').style.display = sum ? 'none' : '';
  if($('#clogLines')) $('#clogLines').style.display = sum ? 'none' : '';
  if($('#clogSumBox')) $('#clogSumBox').style.display = sum ? '' : 'none';
  // 清空只清当前这一页，按钮文字跟着页走
  const c = $('#clogClear');
  if(c){ c.textContent = connLogView === 'deny' ? '清空拒绝' : '清空连接'; c.style.display = sum ? 'none' : ''; }
}
// 汇总页 HTML（最近 24 小时，北京时间）。节点看 连接/拒绝/认证失败/握手失败/到期/超流量，端口看 连接/丢弃。
function connLogSummaryHTML(t, s){
  s = s || {};
  const c = s.counts || {};
  const cats = t.kind === 'port' ? ['连接', '丢弃'] : ['连接', '拒绝', '认证失败', '握手失败', '到期', '超流量'];
  let h = '<div class="clogsumhd">最近 24 小时（北京时间 ' + esc(s.since || '') + ' ～ ' + esc(s.until || '') + '）</div>'
    + '<div class="clogcounts">' + cats.map(k => '<span class="clogcnt"><b>' + Number(c[k] || 0) + '</b>' + esc(k) + '</span>').join('') + '</div>';
  if(t.kind === 'port' && Number(s.drop_packets || 0) > 0)
    h += '<div class="hintline">地区限制丢弃计数器：共 ' + Number(s.drop_packets) + ' 个包（逐条日志有限速，以计数器为准）</div>';
  const top = s.top_ips || [], places = s.places || [];
  h += '<div class="clogsumsec">来源 IP 前 10</div>';
  h += top.length ? '<ol class="clogtop">' + top.map((x, i) => '<li><span class="clogrank">' + (i + 1) + '.</span><span class="clogip">' + esc(x.ip) + '</span><span class="clogpl">' + esc(x.place || '') + '</span><b>' + Number(x.count || 0) + '</b></li>').join('') + '</ol>'
    : '<div class="hintline">最近 24 小时没有记录</div>';
  h += '<div class="clogsumsec">按来源地</div>';
  h += places.length ? '<ul class="clogplaces">' + places.map(x => '<li><span class="clogpl">' + esc(x.place || '') + '</span><b>' + Number(x.count || 0) + '</b></li>').join('') + '</ul>'
    : '<div class="hintline">最近 24 小时没有记录</div>';
  return h;
}
async function loadConnLog(){
  const t = connLogCur; if(!t) return;
  const seq = ++connLogSeq;
  const ip = ($('#clogIP').value || '').trim();
  const view = connLogView;
  let d;
  try{
    d = await api(view === 'sum' ? '/api/connlog/summary?' + connLogQS(t)
      : '/api/connlog?' + connLogQS(t) + '&n=500' + (view === 'deny' ? '&view=deny' : '') + (ip ? '&ip=' + encodeURIComponent(ip) : ''));
  }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(seq !== connLogSeq || connLogCur !== t || view !== connLogView) return; // 已切到别的目标 / 别的页 / 有更新的请求
  if(view === 'sum'){
    if(d.error){ $('#clogSumBox').innerHTML = '<div class="hintline">读取失败：' + esc(d.error) + '</div>'; return; }
    $('#clogOn').checked = !!d.enabled;
    $('#clogStat').textContent = (d.enabled ? '正在记录' : '未开启记录') + ' · 汇总现场按两份日志计算';
    $('#clogWarn').textContent = ''; $('#clogWarn').style.display = 'none';
    $('#clogSumBox').innerHTML = connLogSummaryHTML(t, d.summary);
    return;
  }
  if(d.error){ $('#clogLines').textContent = '读取失败：' + d.error; return; }
  $('#clogOn').checked = !!d.enabled;
  $('#clogStat').textContent = (d.enabled ? '正在记录 · ' : '未开启记录 · ') + connLogSizeText(d.size, d.max);
  let warn = connLogWarnText(t, d);
  // 「拒绝/丢弃」页：这个节点有哪些失败内核不打日志（Hysteria2 密码错、配了 fallback 等），短提示
  const an = view === 'deny' && d.kernel && d.kernel.auth_note;
  if(an) warn = warn ? warn + '；' + an : 'ⓘ ' + an;
  $('#clogWarn').textContent = warn;
  $('#clogWarn').style.display = warn ? '' : 'none';
  renderConnLogLines(d);
}
function openConnLog(t){
  connLogCur = t;
  $('#connlogtitle').textContent = '连接日志 · ' + (t.kind === 'port' ? '端口 ' + t.port : (t.title || t.file));
  $('#connlogbody').innerHTML = connLogBodyHTML(t);
  $('#clogIP').value = '';
  setConnLogView('conn');
  $('#clogConn').onclick = () => { setConnLogView('conn'); return loadConnLog(); };
  $('#clogDeny').onclick = () => { setConnLogView('deny'); return loadConnLog(); };
  $('#clogSum').onclick = () => { setConnLogView('sum'); return loadConnLog(); };
  $('#clogOn').onchange = async () => {
    const on = !!$('#clogOn').checked;
    const r = await postJSON('/api/connlog/toggle', Object.assign(connLogTargetBody(t), {enabled: on}));
    if(r && r.error){ $('#clogOn').checked = !on; toast(r.error, true); return; }
    toast((on ? '已开启连接日志' : '已关闭连接日志（已有记录保留，可清空）') + (r && r.warning ? '；注意：' + r.warning : ''), !!(r && r.warning));
    loadConnLog();
  };
  $('#clogIP').onkeydown = e => { if(e && e.key === 'Enter') loadConnLog(); };
  $('#clogIP').onchange = () => loadConnLog();
  $('#clogRefresh').onclick = e => withBusy((e && e.currentTarget), () => loadConnLog());
  $('#clogClear').onclick = async e => {
    const deny = connLogView === 'deny';
    if(!(await confirmBox(deny ? '清空这份日志的「拒绝/丢弃」记录？连接记录不受影响，清空后不能恢复。'
      : '清空这份日志的「连接」记录？拒绝/丢弃记录不受影响，清空后不能恢复。'))) return;
    const r = await withBusy((e && e.currentTarget), () => postJSON('/api/connlog/clear', Object.assign(connLogTargetBody(t), {view: deny ? 'deny' : 'conn'})));
    if(r && r.error) return toast(r.error, true);
    toast(deny ? '拒绝/丢弃记录已清空' : '连接记录已清空');
    loadConnLog();
  };
  openModal('connlogbox');
  return loadConnLog();
}

// v1.7.15：每条链接一张卡（复制 + 二维码）；IP 直连且这台 VPS 有全局 IPv6 时，IPv4 / IPv6 各一张。
// links_v6 由处理请求的那台机器给（与 links 一一对应，给不了的是空串；老版本子机没有这个字段）。
function linkCardHTML(l, tag){
  // 长链接只显示截断预览（与 WARP 卡片一致），完整链接只进剪贴板/二维码，
  // 全文展开会把弹窗按钮顶出屏幕。
  const preview = l && l.length > 96 ? l.slice(0, 96) + '…（共 ' + l.length + ' 字符）' : (l || '');
  return '<div class="client lcard" data-link="' + esc(l) + '"><div class="crow">'
    + (tag ? '<span class="cemail">' + esc(tag) + '</span>' : '') + '<span class="spacer"></span>'
    + '<button class="icon" data-lqr="1" data-qrtitle="' + esc(tag || '') + '" title="二维码">' + ICON.qr + '</button>'
    + '<button class="icon" data-copy="' + esc(l) + '" title="复制">' + ICON.copy + '</button></div>'
    + '<div class="share">' + esc(preview) + '</div></div>';
}

function linkCardsHTML(links, l6){
  return (links || []).map((l, i) => {
    const v6 = Array.isArray(l6) ? l6[i] : '';
    return v6 ? linkCardHTML(l, 'IPv4') + linkCardHTML(v6, 'IPv6') : linkCardHTML(l, '');
  }).join('');
}

async function showNodeLinks(file){
  // 先开弹窗写读取中：等请求回来才开的话，慢的时候点了像没点。
  $('#lktitle').textContent = '分享链接 · ' + file;
  $('#lkbody').innerHTML = '<div class="empty small">读取中…</div>';
  openModal('linkbox');
  let d;
  try{ d = await api('/api/nodes/detail?file=' + encodeURIComponent(file)); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(d.error){ $('#lkbody').innerHTML = '<div class="empty small">读取失败：' + esc(d.error) + '</div>'; return toast(d.error, true); }
  const n = d.node || {};
  $('#lktitle').textContent = '分享链接 · ' + (n.tag || file);
  const links = n.links || [];
  let html = links.length ? linkCardsHTML(links, d.links_v6) : '<div class="empty small">还没有链接文件</div>';
  // v1.5.24：ShadowTLS 单条链接连上也走不通，要走 JSON 订阅。
  if(n.protocol === 'shadowtls'){
    html += '<div class="dim lnote">ShadowTLS 单条链接连不通，用 JSON 订阅导入：用户页 → 该用户 → “JSON 订阅”。</div>';
  }
  // WireGuard：每用户独立密钥，链接文件里只有主用户的；这里按 peer 列全，
  // 每人一张链接卡（复制/二维码）+ .conf 复制/下载。.conf 全文只进剪贴板
  // 与下载文件，不在页面上展开（长文本会把关闭按钮顶出屏幕）。
  if(n.kind === 'wireguard' && Array.isArray(d.wg_peers)){
    wgPeersCur = d.wg_peers;
    html = d.wg_peers.map((p, i) =>
      '<div class="dim lnote" style="margin-top:10px">' + esc(p.name) + ' · 隧道地址 ' + esc(p.address) + '</div>'
      + linkCardHTML(p.link, p.name)
      + '<div class="rowbtn" style="margin-top:6px">'
      + '<button data-wgconf-copy="' + i + '">复制 .conf</button>'
      + '<button data-wgconf-dl="' + i + '">下载 .conf</button></div>'
    ).join('') || '<div class="empty small">还没有用户</div>';
    html += '<div class="dim lnote">订阅用户在自己的订阅里也能拿到这个节点（wg:// 链接与 JSON 订阅）；.conf 给官方 WireGuard 客户端导入。</div>';
  }
  $('#lkbody').innerHTML = html;
}

var wgPeersCur = [];
document.addEventListener('click', e => {
  const cp = e.target.closest && e.target.closest('[data-wgconf-copy]');
  if(cp){
    const p = wgPeersCur[Number(cp.dataset.wgconfCopy)];
    if(p) copy(p.conf);
    return;
  }
  const dl = e.target.closest && e.target.closest('[data-wgconf-dl]');
  if(dl){
    const p = wgPeersCur[Number(dl.dataset.wgconfDl)];
    if(!p) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([p.conf], {type: 'text/plain'}));
    a.download = (p.name || 'wireguard') + '.conf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }
});

// 二维码库只在第一次点二维码时加载
var qrLib = null;
function loadQR(){
  if(window.qrcode) return Promise.resolve(window.qrcode);
  if(!qrLib) qrLib = new Promise((ok, bad) => {
    const e = document.createElement('script');
    e.src = 'vendor/qrcode.js';
    e.onload = () => window.qrcode ? ok(window.qrcode) : bad(new Error('加载失败'));
    e.onerror = () => { qrLib = null; bad(new Error('加载失败')); };
    (document.head || document.body).appendChild(e);
  });
  return qrLib;
}

function qrDataURL(q, text){
  if(q.stringToBytesFuncs && q.stringToBytesFuncs['UTF-8']) q.stringToBytes = q.stringToBytesFuncs['UTF-8'];
  const c = q(0, 'L');
  c.addData(text, 'Byte');
  c.make();
  return c.createDataURL(4, 2);
}

// 二维码统一弹窗显示（普通节点链接、WARP 节点都走这里），不再在链接下方内嵌展开。
async function showLinkQR(card, title){
  if(!card) return;
  const link = card.dataset.link || '';
  const scheme = (link.split('://')[0] || '').toUpperCase();
  $('#qrtitle').textContent = '二维码' + (title ? ' · ' + title : '') + (scheme ? '（' + scheme + '）' : '');
  $('#qrbody').innerHTML = '<div class="empty small">生成中…</div>';
  openModal('qrbox');
  let q;
  try{ q = await loadQR(); }catch(e){ $('#qrbody').innerHTML = '<div class="empty small">二维码加载失败</div>'; return toast('二维码加载失败', true); }
  let src;
  try{ src = qrDataURL(q, link); }catch(e){ $('#qrbody').innerHTML = '<div class="empty small">链接太长，生成不了二维码</div>'; return toast('链接太长，生成不了二维码', true); }
  // 链接只显示截断预览，完整链接在二维码里；全文展开会把关闭按钮顶出屏幕
  const preview = link.length > 96 ? link.slice(0, 96) + '…（共 ' + link.length + ' 字符）' : link;
  $('#qrbody').innerHTML = '<img class="qrimg" alt="二维码" src="' + esc(src) + '">'
    + '<div class="share qrshare">' + esc(preview) + '</div>';
}

document.addEventListener('click', e => {
  const b = e.target.closest && e.target.closest('[data-lqr]');
  if(b) showLinkQR(b.closest('.lcard'), b.dataset.qrtitle || '');
});

async function showNodeConfig(file){
  $('#logtitle').textContent = '入站配置 · ' + file;
  $('#logtext').value = '读取中…';
  openModal('logbox');
  let d;
  try{ d = await api('/api/nodes/config?file=' + encodeURIComponent(file)); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(d.error){ $('#logtext').value = '读取失败：' + d.error; return toast(d.error, true); }
  $('#logtitle').textContent = '入站配置 · ' + file;
  $('#logtext').value = d.config || '';
  $('#logcopy').onclick = () => copy($('#logtext').value);
  openModal('logbox');
}

async function deleteNodeUI(file){
  const n = (nodesState.nodes || []).find(x => x.file === file);
  const hasCDN = n && (n.cdn_domains || []).length;
  const msg = '确定删除 ' + file + '？\n配置文件、链接、端口放行会一起清掉'
    + (n && n.quick ? '，cf隧道服务也会停掉' : '')
    + (hasCDN ? '。\n该入站有 CDN（' + n.cdn_domains.join('、') + '），确定后还会问要不要删 DNS。' : '。');
  if(!(await confirmBox(msg, true))) return;
  let removeCDN = false;
  if(hasCDN) removeCDN = await confirmBox('同时删除 Cloudflare 上的回源规则和 DNS 记录？', true);
  toast('正在删除 ' + file + '…');
  const d = await postJSON('/api/nodes/delete', {file: file, remove_cdn: removeCDN});
  if(d.error) return toast(d.error, true);
  toast('已删除 ' + file);
  loadNodes();
}

// ---- 节点详情面板 ----

// v1.5.23：管理弹窗先开后填。以前点“管理”要串行等 4 个请求全走完才开弹窗，
// 其中 ensureZones → /api/cf 有凭证时串行调最多 4 次 Cloudflare API
// （实测每次往返约 0.2–0.5 秒，4 次约 1–3 秒），所以点一下要等 3 秒。
// 现在立刻开弹窗显示加载态，detail 与 users 并行发，证书选项等 detail
// 回来再发（它依赖 nodeCur.cert_eligible），回来一项填一项；
// CF 域名不再这里拉，只在点开 CDN/隧道且有凭证时才拉（见 loadZoneSelectOnOpen）。
var nodeSheetSeq = 0;

async function refreshNodeCertOpts(file){
  nodeCertOpts = null;
  if(!nodeCur || !nodeCur.cert_eligible) return;
  try{ nodeCertOpts = await api('/api/nodes/cert-options?file=' + encodeURIComponent(file)); }
  catch(e){ nodeCertOpts = null; }
}

async function openNodeSheet(file){
  const my = ++nodeSheetSeq;
  $('#nodetitle').textContent = '加载中…';
  $('#nodebody').innerHTML = '<div class="hintline">正在读取节点信息…</div>';
  openModal('nodesheet');
  const usersP = (typeof users !== 'undefined' && !(users && (users.users || []).length))
    ? api('/api/users').then(d => { users = d; }).catch(() => {})
    : Promise.resolve();
  let d;
  try{ d = await api('/api/nodes/detail?file=' + encodeURIComponent(file)); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(my !== nodeSheetSeq) return; // 已切到别的节点，不覆盖
  // v1.5.29：文件不存在（gone）时关掉旧弹窗、刷新节点列表，
  // 再告诉用户该入站已不存在，不要留着旧弹窗继续报错。
  if(d.error){ closeModal('nodesheet'); if(d.gone) loadNodes(true); return toast(d.error, true); }
  nodeCur = d.node;
  nodeCur.obfs_password = d.obfs_password || '';
  nodeCur.province_db = d.province_db || null;
  nodeCur.province_settings = d.province_settings || (typeof nodesState !== 'undefined' && nodesState.province_settings) || null;
  await Promise.all([usersP, refreshNodeCertOpts(file)]);
  if(my !== nodeSheetSeq) return;
  $('#nodetitle').textContent = nodeCur.tag;
  $('#nodebody').innerHTML = nodeSheetHTML(nodeCur, d.config || '');
  // v1.5.23：面板是先开后填，innerHTML 在 openModal 之后写，里面的 select
  // （如 Reality 的 #nSNI）不能只靠 MutationObserver 异步补——这里同步增强，
  // 点开就是深色 dsel 菜单，不留原生下拉出现的窗口。
  dselSyncAll($('#nodebody'));
  bindNodeSheet(nodeCur);
}

// v1.5.26：cf隧道协议切换改成弹窗选协议（之前是按当前协议给一两个
// “切到 …”按钮，只允许 WS 互切）。
// v1.5.32：临时隧道只剩 3 种 WS（vless-ws / vmess-ws / trojan-ws）；
// 4 种 XHTTP 下线，不再新建、不再切过去。已有的 XHTTP 隧道入站不删，
// 照常管理、切回 WS。
// v1.5.31：XHTTP 走免费 cf 隧道带不动实际流量，已在服务器上验证过——
// WS 能通（同一条隧道、同一个域名），XHTTP 本地直连通，
// 但走真实 trycloudflare 边缘时两个客户端都通不了实际流量
// （新客户端只显示延迟，是测速探针到边缘的假阳性，不是真的能代理）。
// 根因在边缘不在客户端：XHTTP 的下载是一条长连接流式响应
// （Content-Type: text/event-stream），而 Cloudflare 免费隧道
// 不支持 SSE/流式响应；WS 走 101 升级成原始管道，边缘原样放过。
// 面板侧改不了：入站 {"type":"xhttp","path":...} 与链接格式
// 与标准配置一致，mode 默认 auto（非 Reality 时客户端用 packet-up），
// packet-up 只解决上传，下载仍是流式响应，边缘照样不放行。
// 另：VMess XHTTP 在原来那个客户端上导不进是客户端解析问题
// （Throne 的 VMess 走 sing-box 核心，上游 sing-box 没有 XHTTP 传输），
// 与连不通是两回事，不要混在一起。
var quickKinds = ['vless-ws', 'vmess-ws', 'trojan-ws'];
function quickSwitchBoxHTML(n){
  return quickKinds.map(k => {
    const cur = k === n.kind;
    return '<button data-qsw="' + k + '"' + (cur ? ' disabled' : '')
      + ' style="width:100%;justify-content:flex-start;margin-bottom:6px">'
      + esc(k) + (cur ? '（当前）' : '') + '</button>';
  }).join('');
}
function openQuickSwitchBox(n){
  const file = n.file;
  $('#qswtitle').textContent = '切换协议 · ' + n.tag;
  $('#qswbody').innerHTML = quickSwitchBoxHTML(n);
  document.querySelectorAll('#qswbody [data-qsw]').forEach(b => {
    b.onclick = async () => {
      const target = b.dataset.qsw;
      let tip = '把 cf 隧道切到 ' + target + '？\n会换一个配置文件（编号 +1），端口、路径和用户不变；隧道不重启，域名不变，链接按新协议重写，客户端重新导入新链接就能连上。';
      if(!(await confirmBox(tip))) return;
      closeModal('qswbox');
      quickSwitchNode(file, target);
    };
  });
  openModal('qswbox');
}
async function quickSwitchNode(file, target){
  toast('正在切到 ' + target + '…');
  const d = await postJSON('/api/quick/action', {file, action: 'switch', target});
  if(d.error){
    // v1.5.29：文件已不存在时关掉旧弹窗、刷新列表，不要留着旧弹窗。
    if(d.gone){ closeModal('nodesheet'); loadNodes(true); }
    return toast(d.error, true);
  }
  toast('已切到 ' + target);
  // v1.5.29：切换成功后不要再引用旧文件。返回里有新节点就打开它；
  // 没有新节点时刷新列表，按 target + 最新编号打开新文件
  // （旧文件已被删掉，再打开它就是图 2 那个裸错误）。
  if(d.node && d.node.file){ await openNodeSheet(d.node.file); loadNodes(true); return; }
  const all = await api('/api/nodes').catch(() => null);
  const cand = all && (all.nodes || []).filter(x => x.kind === target).sort((a, b) => b.number - a.number)[0];
  if(cand) await openNodeSheet(cand.file);
  loadNodes(true);
}

// v1.5.29：隧道自查——逐项验证，断在哪一步写清楚，弹日志框显示。
async function quickDiag(file){
  let d;
  try{ d = await api('/api/quick/diag?file=' + encodeURIComponent(file)); }
  catch(e){ return toast('诊断失败：' + String((e && e.message) || e), true); }
  if(d.error){ if(d.gone){ closeModal('nodesheet'); loadNodes(true); } return toast(d.error, true); }
  $('#logtitle').textContent = '诊断 · ' + (nodeCur ? nodeCur.tag : file);
  $('#logtext').value = (d.steps || []).map(s => (s.ok ? '✓ ' : '✗ ') + s.name + '：' + s.detail).join('\n');
  $('#logcopy').onclick = () => copy($('#logtext').value);
  openModal('logbox');
}

// Hysteria2 伪装（masquerade）表单，照 s-ui：开关默认关，打开选类型再填。
// 创建弹窗（prefix=nc）和节点管理弹窗（prefix=n）共用。m 是后端回显的
// 规格对象（{type,url,directory,rewrite_host,status_code,content,headers}），
// null/undefined = 未开启。存量节点的值按形态显示为已开启对应类型。
function masqFormHTML(prefix, m){
  const on = !!m;
  const type = (m && m.type) || '';
  const headers = m && m.headers
    ? Object.keys(m.headers).flatMap(k => (m.headers[k] || []).map(v => k + ': ' + v)).join('\n') : '';
  const sel = (v, label) => '<option value="' + v + '"' + (type === v ? ' selected' : '') + '>' + label + '</option>';
  return '<div class="fgrp"><label class="chk"><input type="checkbox" id="' + prefix + 'MasqOn"' + (on ? ' checked' : '') + '> 伪装站点（masquerade）</label>'
    + '<div id="' + prefix + 'MasqWrap"' + (on ? '' : ' hidden') + '>'
    + '<label class="field"><span>伪装类型</span><select id="' + prefix + 'MasqType">'
    + sel('', 'Simple（填 URL）') + sel('file', '文件目录') + sel('proxy', '反向代理') + sel('string', '固定响应')
    + '</select></label>'
    + '<label class="field" id="' + prefix + 'MasqURLWrap"><span>URL</span>'
    + '<input id="' + prefix + 'MasqURL" type="text" spellcheck="false" autocapitalize="off" placeholder="https://example.com" value="' + esc((m && m.url) || '') + '"></label>'
    + '<label class="field" id="' + prefix + 'MasqDirWrap"><span>目录</span>'
    + '<input id="' + prefix + 'MasqDir" type="text" spellcheck="false" autocapitalize="off" placeholder="/var/www" value="' + esc((m && m.directory) || '') + '"></label>'
    + '<label class="chk" id="' + prefix + 'MasqRewriteWrap"><input type="checkbox" id="' + prefix + 'MasqRewrite"'
    + (m && m.rewrite_host ? ' checked' : '') + '> Rewrite Host（把 Host 改成目标站域名）</label>'
    + '<div id="' + prefix + 'MasqStringWrap">'
    + '<label class="field"><span>状态码（留空默认）</span>'
    + '<input id="' + prefix + 'MasqStatus" type="text" inputmode="numeric" placeholder="200" value="' + esc((m && m.status_code) || '') + '"></label>'
    + '<label class="field"><span>响应内容</span>'
    + '<textarea id="' + prefix + 'MasqContent" style="min-height:64px" spellcheck="false">' + esc((m && m.content) || '') + '</textarea></label>'
    + '<label class="field"><span>Headers（每行一个，Name: value）</span>'
    + '<textarea id="' + prefix + 'MasqHeaders" style="min-height:64px" spellcheck="false" placeholder="Content-Type: text/html">' + esc(headers) + '</textarea></label>'
    + '</div></div></div>';
}
function masqSync(prefix){
  const on = $('#' + prefix + 'MasqOn'), wrap = $('#' + prefix + 'MasqWrap');
  if(!on || !wrap) return;
  wrap.hidden = !on.checked;
  const t = $('#' + prefix + 'MasqType').value;
  $('#' + prefix + 'MasqURLWrap').hidden = !(t === '' || t === 'proxy');
  $('#' + prefix + 'MasqDirWrap').hidden = t !== 'file';
  $('#' + prefix + 'MasqRewriteWrap').hidden = t !== 'proxy';
  $('#' + prefix + 'MasqStringWrap').hidden = t !== 'string';
}
function masqBind(prefix){
  const on = $('#' + prefix + 'MasqOn'), type = $('#' + prefix + 'MasqType');
  if(!on || !type) return;
  on.onchange = () => masqSync(prefix);
  type.onchange = () => masqSync(prefix);
  masqSync(prefix);
}
// 读表单：关 = {ok:true, spec:null}；开 = {ok:true, spec:{...}}；
// 填得不对 = {ok:false, error:'...'}，调用方 toast 后中止提交。
function masqRead(prefix){
  const on = $('#' + prefix + 'MasqOn');
  if(!on || !on.checked) return {ok: true, spec: null};
  const t = $('#' + prefix + 'MasqType').value;
  const url = $('#' + prefix + 'MasqURL').value.trim();
  if(t === ''){
    if(!url) return {ok: false, error: '伪装站点 URL 不能空（不想开就关掉开关）'};
    return {ok: true, spec: {type: '', url}};
  }
  if(t === 'file'){
    const dir = $('#' + prefix + 'MasqDir').value.trim();
    if(!dir) return {ok: false, error: '伪装站点目录不能空'};
    return {ok: true, spec: {type: 'file', directory: dir}};
  }
  if(t === 'proxy'){
    if(!url) return {ok: false, error: '伪装反向代理目标 URL 不能空'};
    return {ok: true, spec: {type: 'proxy', url, rewrite_host: !!$('#' + prefix + 'MasqRewrite').checked}};
  }
  const status = Number($('#' + prefix + 'MasqStatus').value) || 0;
  if(status && (status < 100 || status > 599)) return {ok: false, error: '伪装固定响应状态码要在 100-599 之间'};
  const headers = {};
  for(const line of $('#' + prefix + 'MasqHeaders').value.split('\n')){
    const s = line.trim();
    if(!s) continue;
    const i = s.indexOf(':');
    if(i <= 0) return {ok: false, error: 'Headers 每行要写成 Name: value'};
    const k = s.slice(0, i).trim(), v = s.slice(i + 1).trim();
    (headers[k] = headers[k] || []).push(v);
  }
  const spec = {type: 'string', content: $('#' + prefix + 'MasqContent').value};
  if(status) spec.status_code = status;
  if(Object.keys(headers).length) spec.headers = headers;
  return {ok: true, spec};
}

function nodeSheetHTML(n, config){
  // SS none / 2022-chacha 是单用户方法（没有 users 数组，合成用户显示），
  // 限速按 auth_user 匹配不到，不给限速入口免得设了不生效。
  const ssSingle = n.kind === 'shadowsocks' && ['none', '2022-blake3-chacha20-poly1305'].includes(n.method);
  // WireGuard 没有 auth_user：限速/流量统计/到量停用都不生效，
  // 入口禁用并说明，不假装能限（与 SS 单用户同款处理再进一步明示）。
  const isWG = n.kind === 'wireguard';
  const singleLimitTitle = ' title="Snell / Shadowsocks 单用户：限速/流量不支持，到期时间可用（到期替换凭据，续期或取消到期后恢复）"';
  const singleKind = ssSingle || n.kind === 'snell';
  const users = (n.users || []).map((u, i) => {
    const cred = u.uuid || u.username || u.password || '';
    const canOpenLimit = !!(u.name && !isWG);
    const lim = canOpenLimit ? userLimitText(u.name) : '';
    return '<div class="drow"><span class="grow"><b>' + esc(u.name || ('用户' + (i + 1))) + '</b>'
      + '<div class="dim mono">' + esc(cred) + '</div>'
      + (lim ? '<div class="ulim">' + esc(lim) + '</div>' : '') + '</span>'
      + (canOpenLimit ? '<button data-ulimit="' + esc(u.name) + '"' + (singleKind ? singleLimitTitle : '') + '>' + (singleKind ? '到期/限额' : '限速/流量') + '</button>' : '')
      + (isWG ? '<button disabled title="WireGuard 没有用户名身份（auth_user），限速与流量限制对它不生效">限速/流量不支持</button>' : '')
      + ((!isWG || u.name) ? '<button data-uuid-rotate="' + esc(u.name) + '">' + (isWG ? '换密钥' : '换 UUID') + '</button>' : '')
      + '</div>';
  }).join('') + (isWG ? '' : nodeOffUsers(n).map(name => {
    const lim = userLimitText(name);
    return '<div class="drow"><span class="grow"><b>' + esc(name) + '</b>'
      + '<div class="ulim">已停用' + (lim ? ' · ' + esc(lim) : '') + '</div></span>'
      + '<button data-ulimit="' + esc(name) + '">限速/流量</button></div>';
  }).join(''));
  const tcp = n.port_ok && n.port_ok.tcp, udp = n.port_ok && n.port_ok.udp;
  const isReality = n.reality;
  const isHy2 = n.kind === 'hysteria2';
  const isTuic = n.kind === 'tuic';
  // v1.7.27：流控 TCP+TLS / TCP+Reality；开了加密不显示（已带 flow 的老节点仍显示，好改回无）。
  // v1.7.28：本机内核支持 Vision + VLESS 加密（vision_enc）时加密也显示。
  const canFlow = (n.kind === 'vless-tcp-tls' || n.kind === 'vless-reality');
  const isTrojan = n.protocol === 'trojan';
  const curFlow = ((n.users || []).find(u => u.flow) || {}).flow || '';
  const showFlow = canFlow && (!n.enc_on || !!nodesState.vision_enc || !!curFlow);
  // cf隧道专用入站只显示隧道相关；普通节点不出现 cf隧道
  const canCDN = !n.quick && ['vless-ws', 'vmess-ws', 'trojan-ws', 'vless-xhttp', 'xhttp-udp-tls', 'vmess-xhttp', 'trojan-xhttp'].includes(n.kind);
  const canTunnel = canCDN;
  const canEnc = !n.quick && n.protocol === 'vless';
  const canQuick = !!n.quick;

  return ''
    + '<div class="top" style="gap:5px;margin-bottom:9px">' + nodeBadges(n) + '</div>'

    + '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>基本信息</h3>'
    + '<div class="kvgrid">'
    + '<div class="kvitem"><b>' + n.port + '</b><span>监听端口（' + esc(n.listen || '::') + '）</span></div>'
    + (n.public_port ? '<div class="kvitem"><b>' + n.public_port + '</b><span>对外端口（SNI分流）</span></div>' : '')
    + '<div class="kvitem"><b>' + (n.users || []).length + '</b><span>用户</span></div>'
    + '<div class="kvitem"><b>' + esc(n.protocol) + '</b><span>协议</span></div>'
    + '<div class="kvitem"><b>' + esc(n.file) + '</b><span>配置文件</span></div>'
    + '</div></div>'

    + (isWG ? ('<div class="sec"><h3>WireGuard</h3><div class="fgrp">'
      + '<div class="hintline">隧道网段 ' + esc(n.wg_subnet || '') + '（服务端 .1，用户从 .2 起）· UDP 监听</div>'
      + '<div class="hintline mono" style="overflow-wrap:anywhere">服务端公钥 ' + esc(n.wg_server_pub || '') + '</div>'
      + '<div class="hintline">每用户独立密钥对与隧道地址，在「链接」里按用户复制 wg:// 链接或下载 .conf；订阅用户在自己的订阅里也有。限速、流量统计、到量停用对 WireGuard 不生效（没有用户名身份）；分流在出口页按整节点绑出口，默认直出。</div></div>'
      + '<div class="fgrp"><div class="rowbtn"><input id="nMTU" type="text" inputmode="numeric" value="' + esc(n.wg_mtu || 1280) + '" style="flex:1;min-width:110px">'
      + '<button class="primary" id="nMTUSave">保存 MTU</button>'
      + '<button id="nWGLinks">用户链接 / .conf</button></div></div></div>') : '')

    + (n.cert_eligible ? ('<div class="sec"><h3>证书</h3><div class="fgrp">'
      + '<div class="hintline">' + (n.cert_domain
        ? '当前证书：' + esc(n.cert_domain) + '（' + certKindLabel(n.cert_kind) + '）' + nodeCertDaysText()
        : '未绑定证书') + '</div>'
      + (n.cert_kind === 'self' ? certFpHtml(n, '当前自签证书 SHA256 指纹') : '')
      + '<div class="rowbtn" style="margin-top:8px">'
      + '<button class="primary" id="nCertChange">' + (n.cert_domain ? '更换证书' : '添加证书') + '</button>'
      + ((n.cert_domain && nodeCertCanUnbind(n)) ? '<button class="danger" id="nCertUnbind">解绑</button>' : '')
      + '</div></div></div>') : '')

    + '<div class="sec"><h3>用户<button data-credall="1" style="margin-left:auto">全部换新</button></h3>'
    + (users || '<div class="hintline">这个入站还没有用户</div>') + '</div>'

    + '<div class="sec"><h3>设备连接数量</h3><div class="fgrp">'
    + (n.ip_limit_block
      ? '<div class="hintline">' + esc(n.ip_limit_block) + '</div>'
        + (n.ip_limit_warn ? '<div class="hintline">' + esc(n.ip_limit_warn) + '</div>' : '')
        // 存量已设上限但当前不能新设（旧内核开了 CDN/隧道/SNI）：
        // 回显存量值并允许填 0 关闭，更新内核后自动恢复生效。
        + (n.ip_limit
          ? '<div class="hintline">存量上限 ' + esc(n.ip_limit) + ' 当前不生效；可填 0 关闭，更新内核后会自动恢复生效。</div>'
            + '<div class="rowbtn iplimitrow" style="margin-top:8px"><input id="nIPLimit" type="text" inputmode="numeric" value="' + esc(n.ip_limit) + '" placeholder="不限">'
            + '<button class="primary" id="nIPLimitSave">保存</button></div>'
          : '<div class="rowbtn iplimitrow" style="margin-top:8px"><input id="nIPLimit" type="text" inputmode="numeric" value="" placeholder="不限" disabled>'
            + '<button class="primary" id="nIPLimitSave" disabled>保存</button></div>')
      : (n.ip_limit_warn ? '<div class="hintline">' + esc(n.ip_limit_warn) + '</div>' : '')
        + '<div class="rowbtn iplimitrow" style="margin-top:8px"><input id="nIPLimit" type="text" inputmode="numeric" value="' + esc(n.ip_limit || '') + '" placeholder="不限">'
        + '<button class="primary" id="nIPLimitSave">保存</button></div>')
    + ((n.allowed_provinces || []).length ? '<div class="hintline">连接限制：仅允许 ' + esc(n.allowed_provinces.join('、')) + ' 的中国 IP 连接（回环/私网来源豁免不判定）</div>' : '')
    + (n.province_limit_warn ? '<div class="hintline bad">' + esc(n.province_limit_warn) + '</div>' : '')
    + '</div></div>'

    // 「修改端口」「端口管理」「连接限制」固定一行三等分（普通节点与临时隧道一样，
    // 手机窄屏也不换行），连接限制入口全卡只此一个。
    + ('<div class="sec nactsec"><div class="nact3">'
      + (n.self_steal_mode === 'sni'
        ? '<button id="nPortOpen" disabled title="SNI 分流的偷自己节点对外端口固定 443，不能在这里改">修改端口</button>'
        : '<button id="nPortOpen">修改端口</button>')
      + '<button id="nFwOpen">端口管理</button>'
      + '<button id="nProvOpen">连接限制</button>'
      + '</div></div>')

    + (n.self_steal ? ('<div class="sec"><h3>偷自己伪装站</h3>'
      + '<div id="nSelfStealBox"></div></div>') : '')

    + ((isReality && n.self_steal_mode !== 'sni') ? ('<div class="sec"><h3>' + (n.self_steal ? '切回普通 Reality' : 'Reality 伪装域名') + '</h3><div class="fgrp">'
      + '<div class="rowbtn"><select id="nSNI" style="flex:1;min-width:150px">'
      + (nodesState.reality_sites || []).map(s => '<option' + (n.sni === s ? ' selected' : '') + '>' + esc(s) + '</option>').join('')
      + '</select><button class="primary" id="nSNISave">保存</button></div></div>'
      + '<div class="fgrp"><div class="rowbtn"><input id="nSNICustom" type="text" placeholder="或自己填一个域名" style="flex:1;min-width:140px">'
      + '<button id="nSNICustomSave">用这个</button></div></div></div>') : '')

    + (isHy2 ? ('<div class="sec"><div class="fgrp"><h3>端口跳跃' + (n.hop_on && n.hop_range ? '<span class="mono" id="nHopRange" style="margin-left:8px;font-weight:400">' + esc(n.hop_range) + '</span>' : '') + (n.hop_on ? tag('ok', '已开启') : tag('', '未开启')) + '</h3>'
      + '<div class="row2"><label class="field"><span>起始端口</span><input id="nHopMin" type="text" inputmode="numeric" placeholder="20000" value="' + esc(hopPart(n.hop_range, 0)) + '"></label>'
      + '<label class="field"><span>结束端口</span><input id="nHopMax" type="text" inputmode="numeric" placeholder="20100" value="' + esc(hopPart(n.hop_range, 1)) + '"></label></div>'
      + '<div class="rowbtn"><button id="nHopOn">' + (n.hop_on ? '修改' : '开启') + '</button>'
      + (n.hop_on ? '<button class="danger" id="nHopOff">关闭</button>' : '') + '</div></div>'
      + '<div class="fgrp"><h3>混淆' + (n.obfs_on ? tag('ok', hy2ObfsName(n.obfs_type)) : tag('', '未开启')) + '</h3>'
      + (n.obfs_on ? '<div class="hintline mono">密码 ' + esc(n.obfs_password || '（未读到）') + '</div>' : '')
      + '<div class="rowbtn" style="margin-top:8px"><select id="nObfsType" style="flex:1;min-width:130px">'
      + ['salamander', 'gecko'].map(t => '<option value="' + t + '"' + ((n.obfs_type || 'salamander') === t ? ' selected' : '') + '>' + hy2ObfsName(t) + '</option>').join('')
      + '</select><button id="nObfsOn">' + (n.obfs_on ? '切换 / 换密码' : '开启') + '</button>'
      + (n.obfs_on ? '<button class="danger" id="nObfsOff">关闭</button>' : '') + '</div>'
      + '<div id="nPktBox"' + (n.obfs_type === 'gecko' ? '' : ' hidden') + '>'
      + '<div class="row2" style="margin-top:9px"><label class="field"><span>服务端包长 min</span><input id="nPktServerMin" type="text" inputmode="numeric" value="' + esc(n.obfs_server_min || 512) + '"></label>'
      + '<label class="field"><span>服务端包长 max</span><input id="nPktServerMax" type="text" inputmode="numeric" value="' + esc(n.obfs_server_max || 1200) + '"></label></div>'
      + '<div class="row2"><label class="field"><span>客户端包长 min</span><input id="nPktClientMin" type="text" inputmode="numeric" value="' + esc(n.obfs_client_min || 512) + '"></label>'
      + '<label class="field"><span>客户端包长 max</span><input id="nPktClientMax" type="text" inputmode="numeric" value="' + esc(n.obfs_client_max || 1200) + '"></label></div>'
      + '<div class="rowbtn"><button id="nPktRandom">再次随机</button></div></div></div>'
      + masqFormHTML('n', n.masquerade)
      + '<div class="fgrp"><label class="field"><span>bbr_profile</span><select id="nBBRProfile">'
      + ['standard', 'aggressive', 'conservative'].map(t => '<option value="' + t + '"' + ((n.bbr_profile || 'standard') === t ? ' selected' : '') + '>' + t + '</option>').join('')
      + '</select></label></div>'
      + '<div class="fgrp"><div class="row2"><label class="field"><span>上行带宽 Mbps（0 不限）</span><input id="nUpMbps" type="text" inputmode="numeric" placeholder="不限" value="' + esc(n.up_mbps || '') + '"></label>'
      + '<label class="field"><span>下行带宽 Mbps（0 不限）</span><input id="nDownMbps" type="text" inputmode="numeric" placeholder="不限" value="' + esc(n.down_mbps || '') + '"></label></div></div>'
      + '<div class="fgrp"><label class="chk"><input type="checkbox" id="nIgnoreClientBW"' + (n.ignore_client_bw ? ' checked' : '') + '> 忽略客户端带宽（ignore_client_bandwidth）</label></div>'
      + '<div class="fgrp"><div class="rowbtn"><button class="primary" id="nHy2ParamsSave">保存参数</button></div></div></div>') : '')

    + (isTuic ? ('<div class="sec"><h3>TUIC 拥塞控制</h3><div class="fgrp">'
      + '<div class="rowbtn"><select id="nCongestion" style="flex:1;min-width:150px">'
      + ['bbr', 'cubic', 'new_reno'].map(t => '<option value="' + t + '"' + ((n.congestion || 'bbr') === t ? ' selected' : '') + '>' + t + '</option>').join('')
      + '</select><button class="primary" id="nCongestionSave">保存</button></div></div></div>') : '')

    + (showFlow ? ('<div class="sec"><h3>流控</h3><div class="fgrp">'
      + '<div class="rowbtn"><select id="nFlow" style="flex:1;min-width:180px">'
      + '<option value=""' + (!curFlow ? ' selected' : '') + '>无</option>'
      + '<option value="xtls-rprx-vision"' + (curFlow === 'xtls-rprx-vision' ? ' selected' : '') + '>xtls-rprx-vision</option>'
      + '</select><button class="primary" id="nFlowSave">保存</button></div></div></div>') : '')

    + (isTrojan ? ('<div class="sec"><h3>Trojan fallback</h3><div class="fgrp">'
      + '<div class="hintline">认证失败的连接转发到这个地址（常见是本机网站）；地址和端口都清空就是关闭。</div>'
      + '<div class="row2" style="margin-top:8px"><label class="field"><span>fallback 地址</span><input id="nFallbackServer" type="text" spellcheck="false" autocapitalize="off" placeholder="127.0.0.1" value="' + esc(n.fallback_server || '') + '"></label>'
      + '<label class="field"><span>fallback 端口</span><input id="nFallbackPort" type="text" inputmode="numeric" placeholder="80" value="' + esc(n.fallback_port || '') + '"></label></div>'
      + '<div class="rowbtn"><button class="primary" id="nFallbackSave">保存</button></div></div></div>') : '')

    + ((canCDN || canTunnel || canEnc) ? ('<div class="sec"><h3>扩展</h3><div class="fgrp"><div class="nextrow">'
      + (canCDN ? '<button class="primary" id="nCDNOpen">开启 CDN</button>' : '')
      + (canTunnel ? '<button class="primary" id="nTunOpen">开启隧道</button>' : '')
      + (canEnc ? '<button class="' + (n.enc_on ? 'danger' : 'primary') + '" id="nEncToggle">' + (n.enc_on ? '关闭 VLESS 加密' : '开启 VLESS 加密') + '</button>' : '')
      + '</div>'
      + (canEnc && n.enc_on ? '<div class="hintline" style="margin-top:8px">VLESS 加密已开启，链接里的 encryption 带密钥；关掉会换回 encryption=none。</div>' : '')
      + '</div></div>') : '')

    + (canQuick ? ('<div class="sec"><h3>cf隧道' + (n.quick_on ? tag('acc', '运行中') : tag('', '未运行')) + '</h3><div class="fgrp">'
      + '<div class="hintline mono" id="nQuickDom">' + esc(n.quick_domain || '还没有分配域名') + '</div>'
      // v1.5.27：最后一次启动失败的原因（比如 45 秒没拿到域名、Cloudflare 403），
      // 不要只显示“未运行”，否则不知道是配置问题还是 Cloudflare 不给开通。
      + (n.quick_last_fail ? '<div class="errline" id="nQuickFail" style="white-space:pre-wrap">' + esc(n.quick_last_fail) + '</div>' : '')
      // v1.5.32：该区只剩 3 个按钮一行——启动/重启（换域名）、切换协议、
      // 开启 VLESS 加密（只在 VLESS 隧道上显示）。停止、重置 UUID/路径、
      // 诊断三个按钮去掉（系统页卡片上的停止/诊断还在，后端接口也不动；
      // 停隧道走卡片上的停止按钮）。
      + '</div><div class="fgrp"><div class="rowbtn">'
      + '<button class="primary" id="nQuickStart">' + (n.quick_on ? '重启（换域名）' : '启动') + '</button>'
      + '<button id="nQuickSwitch">切换协议</button>'
      // v1.5.26：VLESS cf隧道入站的加密开关放切换协议按钮右边（非 VLESS 不显示）。
      // 复用 #nEncToggle 的处理（/api/nodes/enc）：开关只 reload，隧道链接跟着换 encryption。
      + (n.protocol === 'vless' ? '<button class="' + (n.enc_on ? 'danger' : 'primary') + '" id="nEncToggle">' + (n.enc_on ? '关闭 VLESS 加密' : '开启 VLESS 加密') + '</button>' : '')
      + '</div></div></div>') : '')

    + '<div class="sec"><h3>链接</h3><div class="linkbox" id="nLinks">'
    + ((n.links || []).map(l => esc(l)).join('\n') || '（还没有链接文件）') + '</div>'
    + '<div class="rowbtn" style="margin-top:8px"><button id="nCopyLinks">复制全部</button>'
    + '<button id="nShowConfig">查看配置</button></div></div>'

    + '<div class="sec"><h3>危险操作</h3><div class="rowbtn">'
    + '<button class="danger" id="nDelete">删除这个入站</button></div></div>';
}

function bindNodeSheet(n){
  const file = n.file;
  // v1.7.40：伪装站管理挪进偷自己节点的管理弹窗（节点页独立卡片已删），
  // 打开弹窗时拉状态渲染进 #nSelfStealBox。
  if(n.self_steal) loadSelfSteal(true);
  // btn 给了就在请求期间禁用并改文案：保存要 reload sing-box，可能要几秒，
  // 没 pending 状态时点了像没点，用户不知道保存没有。
  const run = async (path, body, okText, btn) => {
    const btnText = btn ? btn.textContent : '';
    if(btn){ btn.disabled = true; btn.textContent = '处理中…'; }
    try{
      const d = await postJSON(path, body);
      // v1.5.29：文件不存在（gone）时关掉旧弹窗、刷新列表，只报一次人话错误，
      // 不要留着旧弹窗继续对已删的文件发操作。
      if(d.error){ if(d.gone){ closeModal('nodesheet'); loadNodes(true); } return toast(d.error, true); }
      toast(okText);
      const fresh = await api('/api/nodes/detail?file=' + encodeURIComponent(file)).catch(() => ({}));
      if(fresh.node){
        nodeCur = fresh.node;
        nodeCur.obfs_password = fresh.obfs_password || '';
        nodeCur.province_db = fresh.province_db || null;
        nodeCur.province_settings = fresh.province_settings || null;
        await refreshNodeCertOpts(file);
        $('#nodebody').innerHTML = nodeSheetHTML(nodeCur, fresh.config || '');
        dselSyncAll($('#nodebody')); // 同 openNodeSheet：重建后面板里可能有新 select，同步增强
        bindNodeSheet(nodeCur);
      }
      loadNodes(true);
    }catch(e){
      toast('操作失败：' + String((e && e.message) || e), true);
    }finally{
      if(btn && btn.isConnected){ btn.disabled = false; btn.textContent = btnText; }
    }
  };

  // v1.5.29：换 UUID 按钮以前用 data-cred，和 app.js 出口凭据的委托监听
  // （document 级，closest('[data-cred]')）撞名，点一次会先弹一句假的
  // “这个出口不在了”。改成 data-uuid-rotate，彻底分开。
  document.querySelectorAll('#nodebody [data-uuid-rotate]').forEach(b => {
    b.onclick = async () => {
      const tip = n.kind === 'wireguard'
        ? '把 ' + b.dataset.uuidRotate + ' 的 WireGuard 密钥换成新的？旧链接/.conf 会失效，订阅会自动更新，隧道地址不变。'
        : '把 ' + b.dataset.uuidRotate + ' 的 UUID/密码换成新的？旧链接会失效，订阅会自动更新。';
      if(!(await confirmBox(tip))) return;
      run('/api/nodes/cred', {file: file, user: b.dataset.uuidRotate}, '已换新凭据', b);
    };
  });
  if($('#nMTUSave')) $('#nMTUSave').onclick = e => {
    const mtu = Number($('#nMTU').value);
    if(!mtu || mtu < 576 || mtu > 9000) return toast('MTU 要在 576-9000 之间', true);
    run('/api/nodes/options', {file, mtu}, 'MTU 已保存', (e && e.currentTarget));
  };
  if($('#nWGLinks')) $('#nWGLinks').onclick = () => showNodeLinks(file);
  if($('#nIPLimitSave')) $('#nIPLimitSave').onclick = e => {
    const v = $('#nIPLimit').value.trim();
    const limit = v === '' ? 0 : Number(v);
    if(!Number.isInteger(limit) || limit < 0 || limit > 100) return toast('设备连接数量填 0-100（0 不限）', true);
    run('/api/nodes/ip-limit', {file, ip_limit: limit}, limit ? '节点设备连接数量上限已保存' : '节点设备连接数量已关闭', (e && e.currentTarget));
  };
  const all = document.querySelector('#nodebody [data-credall]');
  if(all) all.onclick = async () => {
    if(!(await confirmBox('把这个入站所有用户的凭据都换一遍？'))) return;
    all.disabled = true; all.textContent = '处理中…';
    let fail = '';
    for(const u of (n.users || [])){
      const d = await postJSON('/api/nodes/cred', {file: file, user: u.name});
      if(d.error){ fail = d.error; break; }
    }
    if(all.isConnected){ all.disabled = false; all.textContent = '全部换新'; }
    if(fail) return toast(fail, true);
    toast('凭据已全部换新'); openNodeSheet(file); loadNodes(true);
  };
  if($('#nPortOpen')) $('#nPortOpen').onclick = () => openNodePortBox(n);
  if($('#nFwOpen')) $('#nFwOpen').onclick = () => openNodeFwBox(n);
  if($('#nProvOpen')) $('#nProvOpen').onclick = () => openNodeProvBox(n);
  const sniRun = async (btn, v) => {
    if(n.self_steal && !(await confirmBox('切回普通 Reality？'))) return;
    run('/api/nodes/reality', {file, sni: v}, 'Reality 域名已改', btn);
  };
  if($('#nSNISave')) $('#nSNISave').onclick = e => sniRun((e && e.currentTarget), $('#nSNI').value);
  if($('#nSNICustomSave')) $('#nSNICustomSave').onclick = e => {
    const v = $('#nSNICustom').value.trim();
    if(!v) return toast('先填域名', true);
    sniRun((e && e.currentTarget), v);
  };
  if($('#nHopOn')) $('#nHopOn').onclick = e => {
    const min = Number($('#nHopMin').value), max = Number($('#nHopMax').value);
    if(!min || !max) return toast('起始和结束端口都要填', true);
    if(max <= min) return toast('结束端口要大于起始端口', true);
    run('/api/nodes/hy2', {file, action: 'hop_on', min_port: min, max_port: max}, n.hop_on ? '端口跳跃已修改' : '端口跳跃已开启', (e && e.currentTarget));
  };
  if($('#nHopOff')) $('#nHopOff').onclick = async e => {
    if(!(await confirmBox('关闭端口跳跃？'))) return;
    run('/api/nodes/hy2', {file, action: 'hop_off'}, '端口跳跃已关闭', (e && e.currentTarget));
  };
  let pktAutoRandomed = false;
  if($('#nObfsType')) $('#nObfsType').onchange = () => {
    const gecko = $('#nObfsType').value === 'gecko';
    if($('#nPktBox')) $('#nPktBox').hidden = !gecko;
    // 从不开 / salamander 切到 Gecko 立即两组随机；存量 Gecko 显示现有值不覆盖
    if(gecko && n.obfs_type !== 'gecko' && !pktAutoRandomed){
      geckoPktFillRandom('n');
      pktAutoRandomed = true;
    }
  };
  if($('#nPktRandom')) $('#nPktRandom').onclick = () => geckoPktFillRandom('n');
  if($('#nObfsOn')) $('#nObfsOn').onclick = e => {
    const t = $('#nObfsType').value;
    const body = {file, action: 'obfs_on', type: t};
    if(t === 'gecko'){
      const pkt = geckoPktRead('n');
      if(!pkt) return toast('包长要填整数，0 < min ≤ max ≤ 2048', true);
      Object.assign(body, pkt);
    }
    run('/api/nodes/hy2', body, hy2ObfsName(t) + ' 混淆已开启', (e && e.currentTarget));
  };
  if($('#nObfsOff')) $('#nObfsOff').onclick = async e => {
    if(!(await confirmBox('关闭混淆？'))) return;
    run('/api/nodes/hy2', {file, action: 'obfs_off'}, '混淆已关闭', (e && e.currentTarget));
  };
  masqBind('n');
  if($('#nHy2ParamsSave')) $('#nHy2ParamsSave').onclick = e => {
    const up = Number($('#nUpMbps').value) || 0, down = Number($('#nDownMbps').value) || 0;
    if(up < 0 || down < 0) return toast('带宽不能为负数', true);
    const mq = masqRead('n');
    if(!mq.ok) return toast(mq.error, true);
    run('/api/nodes/options', {file, masquerade: mq.spec,
      bbr_profile: $('#nBBRProfile').value, up_mbps: up, down_mbps: down,
      ignore_client_bw: !!$('#nIgnoreClientBW').checked}, 'Hysteria2 参数已保存', (e && e.currentTarget));
  };
  if($('#nCongestionSave')) $('#nCongestionSave').onclick = e =>
    run('/api/nodes/options', {file, congestion: $('#nCongestion').value}, '拥塞控制已保存', (e && e.currentTarget));
  if($('#nFlowSave')) $('#nFlowSave').onclick = e =>
    run('/api/nodes/options', {file, flow: $('#nFlow').value}, 'flow 已保存', (e && e.currentTarget));
  if($('#nFallbackSave')) $('#nFallbackSave').onclick = e => {
    const server = $('#nFallbackServer').value.trim(), port = Number($('#nFallbackPort').value) || 0;
    if(!!server !== !!port) return toast('fallback 地址和端口要同时填（或都清空关闭）', true);
    run('/api/nodes/options', {file, fallback_server: server, fallback_port: port},
      server ? 'fallback 已保存' : 'fallback 已关闭', (e && e.currentTarget));
  };
  document.querySelectorAll('#nodebody [data-ulimit]').forEach(b => {
    b.onclick = e => { e.stopPropagation(); openUser(b.dataset.ulimit, () => openNodeSheet(file)); };
  });
  if($('#nCDNOpen')) $('#nCDNOpen').onclick = () => openCDNBox(n);
  if($('#nTunOpen')) $('#nTunOpen').onclick = () => openTunBox(n);
  if($('#nCertChange')) $('#nCertChange').onclick = () => openNodeCertBox(file);
  if($('#nCertUnbind')) $('#nCertUnbind').onclick = async e => {
    if(!(await confirmBox(nodeCertUnbindText(n)))) return;
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/nodes/cert', {file, action: 'unbind'}));
    if(d.error) return toast(d.error, true);
    toast('证书已解绑');
    openNodeSheet(file); loadNodes(true);
  };
  if($('#nEncToggle')) $('#nEncToggle').onclick = async e => {
    if(n.enc_on){
      if(!(await confirmBox('关闭 VLESS 加密？链接会换回 encryption=none，已经连上的客户端要重新导入。'))) return;
      run('/api/nodes/enc', {file, action: 'off'}, 'VLESS 加密已关闭', (e && e.currentTarget));
    } else {
      run('/api/nodes/enc', {file, action: 'on'}, 'VLESS 加密已开启', (e && e.currentTarget));
    }
  };
  if($('#nQuickSwitch')) $('#nQuickSwitch').onclick = () => openQuickSwitchBox(n);
  const quickCall = async (action, okText, btn) => {
    // 隧道启动可能等几十秒拿域名，没 pending 时最像点了没反应。
    const d = await withBusy(btn, () => postJSON('/api/quick/action', {file, action}));
    // 失败也要重开弹窗：失败原因（.lastfail）写在节点数据里，重开才能看到，
    // 只弹 toast 的话用户不知道到底为什么失败。
    // v1.5.29：文件不存在（gone）时不重开——旧文件已删，重开只会再报一次错；
    // 关掉旧弹窗、刷新列表、只报一次人话错误。
    if(d.error){ toast(d.error, true); if(d.gone){ closeModal('nodesheet'); loadNodes(true); return; } openNodeSheet(file); loadNodes(true); return; }
    toast(okText);
    openNodeSheet(file); loadNodes(true);
  };
  // v1.5.30：这个按钮在隧道在跑时文案是“重启（换域名）”，在跑时点它就是
  // 强制重启换域名（action "restart"）；quickStart 现在是幂等的，在跑时
  // 点 "start" 不会重启、不换域名，和按钮文案对不上，所以在跑时改调 restart。
  // 没在跑时文案是“启动”，调幂等的 "start"。
  // v1.5.32：节点弹窗 cf隧道区里停止、重置 UUID/路径、诊断三个按钮已去掉，
  // 这里只剩启动/重启（换域名）走 quickCall；停隧道走系统页卡片上的停止按钮。
  if($('#nQuickStart')) $('#nQuickStart').onclick = async e => {
    if(n.quick_on){
      if(!(await confirmBox('重启这条 cf隧道？会换一个新域名，客户端要重新导入。'))) return;
      quickCall('restart', 'cf隧道已重启', (e && e.currentTarget));
    } else {
      quickCall('start', 'cf隧道已启动', (e && e.currentTarget));
    }
  };
  $('#nCopyLinks').onclick = () => copy($('#nLinks').textContent);
  $('#nShowConfig').onclick = () => showNodeConfig(file);
  $('#nDelete').onclick = () => { closeModal('nodesheet'); deleteNodeUI(file); };
}

// ================= 节点「修改端口 / 端口管理 / 连接限制」三个弹窗 =================
// 节点管理页的「修改端口」区块改成一行三个按钮（手机窄屏也三等分不换行），
// 每个按钮打开一个弹窗：修改端口（/api/nodes/port）、端口管理（复用 /api/firewall）、
// 连接限制（中国省份白名单，/api/nodes/provinces 与 /api/nodes/provinces/refresh）。

// 34 个省级行政区规范简称，顺序与后端 cnProvinces 一致。
var CN_PROVINCES = ['北京','天津','河北','山西','内蒙古','辽宁','吉林','黑龙江','上海','江苏','浙江','安徽','福建','江西','山东','河南','湖北','湖南','广东','广西','海南','重庆','四川','贵州','云南','西藏','陕西','甘肃','青海','宁夏','新疆','香港','澳门','台湾'];

var nodePortCur = null;
var nodeFwCur = null;
var nodeFwData = {};
var nodeProvCur = null;
var nodeProvSel = new Set();
var nodeProvDB = null;
var nodeProvSettings = {offline_only: false, official_sources_only: false};
// 连接限制弹窗（#nodeprov）有两种模式：
//   node —— 节点页「连接限制」：单个 sing-box 节点（/api/nodes/provinces，node_provinces）；
//   port —— 已放行端口「管理 → 连接地区限制」：防火墙 nftables 按端口限制任意服务
//           （/api/firewall/provinces，port_provinces）。
var nodeProvMode = 'node';
var nodeProvPort = 0;
var nodeProvRisk = '';
var nodeProvNginxPorts = [];
var nodeProvModes = {};
var nodeProvTouched = false;

// ---- 修改端口 ----
function nodePortBoxHTML(n){
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>监听端口</h3><div class="fgrp">'
    + '<label class="field"><span>新端口（1-65535）</span><input id="nPortNew" type="text" inputmode="numeric" value="' + esc(n.port || '') + '"></label>'
    + '<div class="hintline">' + (n.quick
      ? '临时隧道端口只听本机回环、不对外放行；保存后同步更新 cloudflared 指向新端口并重启隧道，域名会换新，链接与订阅自动更新。'
      : '保存后会同步更新链接与订阅，并自动放行新端口、清理旧端口放行规则。') + '</div></div></div>';
}

function openNodePortBox(n){
  nodePortCur = n;
  $('#nodeporttitle').textContent = '修改端口 · ' + (n.tag || n.file);
  $('#nodeportbody').innerHTML = nodePortBoxHTML(n);
  $('#nPortNewSave').onclick = async e => {
    const p = Number(($('#nPortNew').value || '').trim());
    if(!p) return toast('端口要填数字', true);
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/nodes/port', {file: n.file, port: p}));
    if(d.error){
      toast(d.error, true);
      if(d.gone){ closeModal('nodeport'); closeModal('nodesheet'); loadNodes(true); }
      return;
    }
    toast('端口已改');
    closeModal('nodeport');
    openNodeSheet(n.file);
    loadNodes(true);
  };
  openModal('nodeport');
}

// ---- 端口管理（复用 /api/firewall：放行 / 关闭 / 协议 / 来源 IP 限制） ----
function nodeExposedPort(n){ return (n.public_port && n.public_port > 0) ? n.public_port : n.port; }
function nodeFwProtos(n){
  const need = (n.kind === 'hysteria2' || n.kind === 'tuic' || n.kind === 'wireguard' || n.transport === 'quic') ? 'udp'
    : (n.kind === 'xhttp-udp-tls' || n.kind === 'naiveproxy') ? 'both' : 'tcp';
  return need === 'both' ? ['tcp', 'udp'] : [need];
}
function nodeFwEntry(fw, port){
  return ((fw && fw.allowed) || []).find(x => x.port === port) || null;
}

function nodeFwBoxHTML(n, fw){
  const port = nodeExposedPort(n);
  const p = nodeFwEntry(fw, port);
  const protos = nodeFwProtos(n);
  let proto = 'both';
  if(p && p.tcp && p.udp) proto = 'both';
  else if(p && p.tcp) proto = 'tcp';
  else if(p && p.udp) proto = 'udp';
  else proto = protos.length === 2 ? 'both' : protos[0];
  const curIP = p ? ((proto === 'udp' ? p.udp_ip : p.tcp_ip) || {}) : {};
  const ipMode = (curIP && curIP.mode) || 'none';
  const ips = ipMode === 'custom' ? (curIP.detail || '') : '';
  const cdns = ipMode === 'cdn' ? fwCDNVendorsFromDetail(curIP.detail) : ['cloudflare', 'gcore', 'aws'];
  const statusText = p
    ? ((p.tcp ? 'TCP 已放行' : 'TCP 未放行') + ' · ' + (p.udp ? 'UDP 已放行' : 'UDP 未放行') + ' · IP 限制：' + fwIPModeText(p))
    : '端口 ' + port + ' 还没放行';
  const closeBtns = [];
  if(p && p.tcp && p.udp) closeBtns.push('<button class="danger" id="nfwCloseBoth">关闭放行</button>');
  if(p && p.tcp) closeBtns.push('<button class="danger" id="nfwCloseTCP">关闭 TCP</button>');
  if(p && p.udp) closeBtns.push('<button class="danger" id="nfwCloseUDP">关闭 UDP</button>');
  if(n.quick){
    // 临时隧道端口只听回环、定版不对外放行：端口管理只看状态，
    // 若历史残留放行规则可在这里关闭，不提供放行设置。
    return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>端口 ' + port + '</h3>'
      + '<div class="dlist"><div class="drow"><span class="grow">' + esc(statusText) + '</span></div></div>'
      + '<div class="hintline">临时隧道端口只听本机回环（127.0.0.1），不对外放行，流量只经 cloudflared 隧道进来。</div>'
      + '</div>'
      + (closeBtns.length ? '<div class="sec"><h3>关闭放行</h3><div class="rowbtn">' + closeBtns.join('') + '</div><div class="hintline">检测到这个隧道端口有放行规则，建议关闭，关闭后只经隧道访问。</div></div>' : '');
  }
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>端口 ' + port + '</h3>'
    + '<div class="dlist"><div class="drow"><span class="grow">' + esc(statusText) + '</span></div></div>'
    + (fw && fw.available === false ? '<div class="hintline bad">没有检测到 nftables，端口放行/限制可能不生效。</div>' : '')
    + '</div>'
    + (closeBtns.length ? '<div class="sec"><h3>关闭放行</h3><div class="rowbtn">' + closeBtns.join('') + '</div><div class="hintline">关闭后该协议不再放行（规则删除并保存）。</div></div>' : '')
    + '<div class="sec"><h3>放行设置</h3>'
    + fwAllowFormHTML('nfw', proto, ipMode, ips, cdns)
    + '</div>';
}

function renderNodeFwBox(n, fw){
  nodeFwData = fw || {};
  const port = nodeExposedPort(n);
  $('#nfwtitle').textContent = '端口管理 · ' + port;
  $('#nfwbody').innerHTML = nodeFwBoxHTML(n, nodeFwData);
  dselSyncAll($('#nfwbody'));
  fwBindIPModeForm('nfw');
  fwSetCDNWarn('nfw', nodeFwData.cdn || {});
  const reload = async () => {
    const r = await api('/api/firewall').catch(() => null);
    renderNodeFwBox(n, (r && r.firewall) || {});
    // 刷新底下的节点弹窗数据（端口放行角标），但不调用 openNodeSheet——
    // 那会把 #nodesheet 重新 append 到 body 末尾，叠到端口管理弹窗上面。
    if($('#nodesheet').classList.contains('open')){
      try{
        const d = await api('/api/nodes/detail?file=' + encodeURIComponent(n.file));
        if(d && d.node && nodeCur && nodeCur.file === n.file){
          nodeCur = d.node;
          nodeCur.obfs_password = d.obfs_password || '';
          nodeCur.province_db = d.province_db || null;
          nodeCur.province_settings = d.province_settings || null;
          $('#nodebody').innerHTML = nodeSheetHTML(nodeCur, d.config || '');
          dselSyncAll($('#nodebody'));
          bindNodeSheet(nodeCur);
        }
      }catch(e){}
    }
    loadNodes(true);
  };
  const closeOne = async (proto, btn) => {
    const label = proto === 'both' ? 'TCP+UDP' : proto.toUpperCase();
    if(!(await confirmBox('关闭端口 ' + port + ' 的 ' + label + ' 放行？'))) return;
    const r = await withBusy(btn, () => postJSON('/api/firewall', {action: 'close', port, proto}));
    if(r.error) return toast(r.error, true);
    toast('已关闭 ' + port + '/' + label);
    reload();
  };
  if($('#nfwCloseTCP')) $('#nfwCloseTCP').onclick = e => closeOne('tcp', e && e.currentTarget);
  if($('#nfwCloseUDP')) $('#nfwCloseUDP').onclick = e => closeOne('udp', e && e.currentTarget);
  if($('#nfwCloseBoth')) $('#nfwCloseBoth').onclick = e => closeOne('both', e && e.currentTarget);
  if($('#nfwSave')) $('#nfwSave').onclick = async e => {
    const f = fwReadIPModeForm('nfw');
    if(f.ipMode === 'custom' && !f.ips) return toast('“特定 IP”请至少填一个 IP，留空等于放行全网；不限制请改回“不限制”', true);
    const r = await withBusy(e && e.currentTarget, () => postJSON('/api/firewall', {action: 'allow', port, proto: f.proto, ip_mode: f.ipMode, ips: f.ips, cdn: f.cdn}));
    if(r.error) return toast(r.error, true);
    toast('端口 ' + port + ' 已放行并保存' + fwCDNSyncText(r));
    reload();
  };
}

async function openNodeFwBox(n){
  nodeFwCur = n;
  $('#nfwtitle').textContent = '端口管理 · ' + nodeExposedPort(n);
  $('#nfwbody').innerHTML = '<div class="hintline">正在读取防火墙状态…</div>';
  openModal('nodefw');
  let d;
  try{ d = await api('/api/firewall'); }catch(e){ d = {error: String((e && e.message) || e)}; }
  if(nodeFwCur !== n) return; // 已切到别的节点
  if(d.error){ $('#nfwbody').innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  renderNodeFwBox(n, d.firewall || {});
}

// ---- 连接限制（中国省份白名单） ----
function provinceDBLine(db, portMode){
  if(!db || !db.loaded){
    // 节点级未命中走在线复核、查不到默认放行（fail-open）；端口级只用
    // 离线库、查不到一律丢弃（fail-closed），没库时根本保存不了。
    return (portMode
      ? '离线分省库未下载：端口连接地区限制只用离线库，没库无法保存（不会默认放行），请先点「更新离线库」'
      : '离线分省库未下载：未命中在线复核，查不到默认放行')
      + ((db && db.load_err) ? '（' + db.load_err + '）' : '');
  }
  const t = String(db.updated_at || '').replace('T', ' ').slice(0, 16);
  const src4 = String(db.source_v4 || ''), src6 = String(db.source_v6 || '');
  const src = src4 && src6 ? (src4 === src6 ? src4 : src4 + ' / ' + src6) : (src4 || src6);
  return '离线分省库已加载：IPv4 ' + (db.count || 0) + ' 段'
    + (db.foreign_count ? '（含境外 ' + db.foreign_count + ' 段）' : '')
    + ' / IPv6 ' + (db.count_v6 || 0) + ' 段'
    + (db.foreign_count_v6 ? '（含境外 ' + db.foreign_count_v6 + ' 段）' : '')
    + (t ? ' · 更新于 ' + t : '') + (db.stale ? '（已超过 7 天，建议更新）' : '')
    + (src ? ' · 来源 ' + src : '')
    + (db.warning ? '（' + db.warning + '）' : '');
}

function nodeProvBoxHTML(n, selected, db, settings){
  db = db || n.province_db || {};
  settings = settings || nodeProvSettings || {};
  const sel = new Set(selected || []);
  const block = n.province_limit_block || '';
  const chips = CN_PROVINCES.map(p => '<button class="pchip' + (sel.has(p) ? ' on' : '') + '" data-prov="' + p + '"'
    + (block ? ' disabled' : '') + '>' + p + '</button>').join('');
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>离线分省库</h3><div class="fgrp">'
    + '<div class="hintline" id="nProvDBLine">' + esc(provinceDBLine(db)) + '</div>'
    + '<div class="rowbtn" style="margin-top:8px"><button id="nProvDBRefresh">更新离线库</button></div>'
    + '<label class="chk" style="margin-top:9px"><input type="checkbox" id="nProvOfflineOnly"'
    + (settings.offline_only ? ' checked' : '') + '> 纯离线模式（不外发客户端 IP）</label>'
    + '<label class="chk" style="margin-top:6px"><input type="checkbox" id="nProvOfficialOnly"'
    + (settings.official_sources_only ? ' checked' : '') + '> 仅官方 GitHub 源（禁用第三方镜像）</label>'
    + '</div></div>'
    + '<div class="hintline">' + (n.trusted_rules
      ? '节点层真实 IP 还原（sing-box 内核已支持三家 CDN）：Cloudflare 用 CF-Connecting-IP，AWS CloudFront 用 CloudFront-Viewer-Address（剥端口，缺失/无效回退 X-Forwarded-For 最右），Gcore 默认用 X-Forwarded-For 最右非边缘（未验证前不采信 X-Real-IP）；按 TCP 对端所属边缘段只采信对应一家，跨厂商伪造头不认。CDN / 隧道节点对账自动下发规则。'
      : '节点层真实 IP 还原（sing-box 内核单头模式）：当前内核只支持 Cloudflare 的 CF-Connecting-IP；套 AWS CloudFront（CloudFront-Viewer-Address 带端口）或 Gcore 的节点暂不能在节点层还原，需先在系统页更新 sing-box 内核后生效（同版本号也要重装最新包）。面板与 nginx 网页端口的地区限制已支持三家 CDN。') + '</div>'
    + (block ? '<div class="errline">' + esc(block) + '</div>' : '')
    + (n.province_limit_warn ? '<div class="errline">' + esc(n.province_limit_warn) + '</div>' : '')
    + '<div class="sec"><h3>仅允许这些省份连接' + (sel.size ? '（已选 ' + sel.size + ' 个）' : '（未选 = 关闭限制）') + '</h3>'
    + '<div class="provgrid">' + chips + '</div></div>'
    + '<div class="sec"><h3>判定修正</h3><div id="nProvOvWrap">' + provOverrideHTML('n') + '</div></div>';
}

function bindNodeProvChips(){
  bindProvOverrides('n');
  loadProvOverrides('n');
  document.querySelectorAll('#nodeprovbody [data-prov]').forEach(b => {
    b.onclick = () => {
      const p = b.dataset.prov;
      nodeProvTouched = true;
      if(nodeProvSel.has(p)) nodeProvSel.delete(p); else nodeProvSel.add(p);
      renderNodeProvBox();
    };
  });
  const ref = $('#nProvDBRefresh');
  if(ref) ref.onclick = async e => {
    const btn = (e && e.currentTarget) || ref;
    const r = await withBusy(btn, () => postJSON('/api/nodes/provinces/refresh', {}));
    if(r && r.province_db) nodeProvDB = r.province_db;
    if(r && r.province_settings) nodeProvSettings = r.province_settings;
    if(r && r.error){ toast('更新离线库失败：' + r.error, true); renderNodeProvBox(); return; }
    toast('离线分省库已更新');
    renderNodeProvBox();
  };
  const bindProvToggle = (id, key, onText, offText) => {
    const cb = $('#' + id);
    if(!cb) return;
    cb.onchange = async () => {
      const before = Object.assign({}, nodeProvSettings);
      const next = {offline_only: !!nodeProvSettings.offline_only, official_sources_only: !!nodeProvSettings.official_sources_only};
      next[key] = !!cb.checked;
      nodeProvSettings = next;
      const r = await postJSON('/api/nodes/provinces/settings', next);
      if(r && r.error){ nodeProvSettings = before; toast('保存设置失败：' + r.error, true); renderNodeProvBox(); return; }
      if(r && r.settings) nodeProvSettings = r.settings;
      if(typeof nodesState !== 'undefined') nodesState.province_settings = nodeProvSettings;
      if(nodeProvCur) nodeProvCur.province_settings = nodeProvSettings;
      toast(nodeProvSettings[key] ? onText : offText);
      renderNodeProvBox();
    };
  };
  bindProvToggle('nProvOfflineOnly', 'offline_only', '已开启纯离线模式', '已关闭纯离线模式');
  bindProvToggle('nProvOfficialOnly', 'official_sources_only', '已开启仅官方 GitHub 源', '已关闭仅官方 GitHub 源');
}

function renderNodeProvBox(){
  if(nodeProvMode === 'port'){
    // 按端口模式：nftables 层按端口限制任意服务，不绑定任何节点。
    $('#nodeprovbody').innerHTML = portProvBoxHTML(Array.from(nodeProvSel), nodeProvDB || {}, nodeProvSettings, nodeProvPort, nodeProvRisk);
    bindNodeProvChips();
    const save = $('#nProvSave');
    if(save) save.disabled = false;
    return;
  }
  const n = nodeProvCur; if(!n) return;
  $('#nodeprovbody').innerHTML = nodeProvBoxHTML(n, Array.from(nodeProvSel), nodeProvDB || n.province_db || {}, nodeProvSettings);
  bindNodeProvChips();
  const save = $('#nProvSave');
  if(save){
    const block = n.province_limit_block || '';
    const curCnt = (n.allowed_provinces || []).length;
    // 被拦（WG / CDN 旧内核等）不能新开，但存量限制可以清空关闭
    save.disabled = !!block && !(nodeProvSel.size === 0 && curCnt > 0);
  }
}

// 按端口模式（#fwmanage → 连接地区限制）的弹窗正文：复用 34 省多选、
// 离线库状态与更新按钮、全局开关；文案按端口级 fail-closed 实情写。
function portProvBoxHTML(selected, db, settings, port, risk){
  db = db || {};
  settings = settings || {};
  const sel = new Set(selected || []);
  const chips = CN_PROVINCES.map(p => '<button class="pchip' + (sel.has(p) ? ' on' : '') + '" data-prov="' + p + '">' + p + '</button>').join('');
  const isNginx = (nodeProvNginxPorts || []).includes(Number(port)) || nodeProvModes[String(port)] === 'nginx';
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>离线分省库</h3><div class="fgrp">'
    + '<div class="hintline" id="nProvDBLine">' + esc(provinceDBLine(db, true)) + '</div>'
    + ((db && db.loaded && !db.count_v6) ? '<div class="hintline bad">警告：离线库还没有 IPv6 段表，保存后 IPv6 来源将被全部拒绝（回环/私网除外），请先点「更新离线库」补齐 IPv6。</div>' : '')
    + '<div class="rowbtn" style="margin-top:8px"><button id="nProvDBRefresh">更新离线库</button></div>'
    + '<label class="chk" style="margin-top:9px"><input type="checkbox" id="nProvOfflineOnly"'
    + (settings.offline_only ? ' checked' : '') + '> 纯离线模式（全局开关，只影响节点连接限制；端口限制本来就只用离线库）</label>'
    + '<label class="chk" style="margin-top:6px"><input type="checkbox" id="nProvOfficialOnly"'
    + (settings.official_sources_only ? ' checked' : '') + '> 仅官方 GitHub 源（全局开关，禁用第三方镜像）</label>'
    + '</div></div>'
    + '<div class="sec"><h3>仅允许这些省份连接' + (sel.size ? '（已选 ' + sel.size + ' 个）' : '（未选 = 关闭限制）') + '</h3>'
    + '<div class="provgrid">' + chips + '</div>'
    + (isNginx
      ? '<div class="hintline">只用离线库：境外、非所选省份、库里没有的新号段都会被拒绝（403）；回环/私网来源豁免。经隧道进来的来源是回环、豁免不判定。</div></div>'
      : '<div class="hintline">按端口统一生效：通过防火墙（nftables）限制端口 ' + esc(port) + ' 的全部 TCP/UDP 连接（IPv4 与 IPv6），对挂在这个端口上的所有服务生效（节点 / 网页等）。只用离线库、查不到一律丢弃（fail-closed）：境外、非所选省份、库里没有的新号段都会被丢弃，新号段需先点「更新离线库」；回环/私网/链路本地来源豁免。注意口径：走 CDN 回源的端口来源是 CDN 边缘 IP（多为境外），叠加地区限制会把回源一起丢弃，所以「仅 CDN IP」放行的端口和挂着开 CDN 节点的端口不允许开启，节点请改用节点页「连接限制」（按 CF-Connecting-IP 还原真实 IP）；经隧道（cloudflared 等）进来的连接来源是本机回环、豁免不判定，限制对它不起作用；Docker 发布端口 / DNAT 转发的流量不经过本机 input，也不在此限制范围内。</div></div>')
    + '<div class="sec"><h3>判定修正</h3><div id="nProvOvWrap">' + provOverrideHTML('n') + '</div></div>';
}

var nodeProvSaving = false;
// 保存连接限制前更新离线库（仅服务器从没更新过/无可用离线库时才走；
// 已有离线库直接保存，不再每次保存都先更新）。返回 {ok, error, localLoaded}：
//   - 后台或别的请求正在更新（busy）：稍等重试几次，仍忙就按失败处理，
//     由调用方决定是否沿用本地库；
//   - localLoaded 以接口回的 province_db.loaded 或当前已知 nodeProvDB 为准。
var nodeProvBusyRetryMs = 1500;
async function nodeProvRefreshBeforeSave(){
  let up = null;
  for(let i = 0; i < 4; i++){
    up = await postJSON('/api/nodes/provinces/refresh', {});
    if(up && up.province_db) nodeProvDB = up.province_db;
    if(up && up.province_settings) nodeProvSettings = up.province_settings;
    if(!(up && up.error && up.busy)) break;
    if(i < 3) await new Promise(r => setTimeout(r, nodeProvBusyRetryMs));
  }
  if(up && !up.error) return {ok: true};
  return {ok: false, error: (up && up.error) || '未知错误', localLoaded: !!(nodeProvDB && nodeProvDB.loaded)};
}
function bindNodeProvFooter(){
  $('#nProvClear').onclick = () => { if(nodeProvSaving) return; nodeProvSel = new Set(); nodeProvTouched = true; renderNodeProvBox(); };
  $('#nProvSave').onclick = async e => {
    if(nodeProvSaving) return;
    const list = CN_PROVINCES.filter(p => nodeProvSel.has(p));
    const btn = (e && e.currentTarget) || $('#nProvSave');
    const btnText = btn ? btn.textContent : '';
    nodeProvSaving = true;
    let staleWarn = '';
    try{
      // 清空 / 关闭限制（未选任何省份）不依赖离线库：跳过更新直接保存，
      // 免得 GitHub 不通或后台正在更新时连“关掉限制”都做不到。
      // 服务器已有可用离线库也直接保存；只有从没更新过（无库/状态未知）
      // 才先更新离线库再保存，后端同口径兜底。
      if(list.length && !(nodeProvDB && nodeProvDB.loaded)){
        if(btn){ btn.disabled = true; btn.textContent = '更新离线库中…'; }
        const up = await nodeProvRefreshBeforeSave();
        if(!up.ok){
          // 更新失败：本地已有离线库就沿用旧库继续保存（明确提示），
          // 一点本地库都没有才不保存。
          if(!up.localLoaded){
            toast('更新离线库失败，本地也没有离线库，未保存：' + (up.error || '未知错误'), true);
            renderNodeProvBox();
            return;
          }
          staleWarn = '离线库更新失败（' + (up.error || '未知错误') + '），已用本地旧离线库保存';
        }
      } else if(btn){ btn.disabled = true; }
      if(btn && btn.isConnected !== false) btn.textContent = '保存中…';
      if(nodeProvMode === 'port'){
        const port = nodeProvPort;
        const r = await postJSON('/api/firewall/provinces', {port, provinces: list});
        if(r.error){ toast(r.error, true); return; }
        const warns = (r.warnings || []).slice();
        if(staleWarn) warns.unshift(staleWarn);
        toast((list.length ? ('端口 ' + port + ' 连接地区限制已保存：仅 ' + list.join('、') + '（回环/私网除外）') : ('端口 ' + port + ' 连接地区限制已关闭'))
          + (warns.length ? '；警告：' + warns.join('；') : ''), !!warns.length);
        if(r.province_db) nodeProvDB = r.province_db;
        if(typeof nodesState !== 'undefined' && r.province_db) nodesState.province_db = r.province_db;
        if(r.province_settings){ nodeProvSettings = r.province_settings; if(typeof nodesState !== 'undefined') nodesState.province_settings = nodeProvSettings; }
        // 先就地更新本地 sysState 并刷新 #fwmanage 里的状态，再拉一次系统页数据对齐服务端。
        if(typeof sysState !== 'undefined' && sysState && sysState.firewall && Array.isArray(sysState.firewall.allowed)){
          const ap = sysState.firewall.allowed.find(x => Number(x.port) === Number(port));
          if(ap){
            ap.allowed_provinces = list;
            if(r.limit_or !== undefined) ap.limit_or = !!r.limit_or;
          }
        }
        closeModal('nodeprov');
        renderFwProvSection(port);
        syncFwBothSwitch(port);
        loadSystem(true);
        return;
      }
      const cur = nodeProvCur;
      if(!cur) return;
      const r = await postJSON('/api/nodes/provinces', {file: cur.file, provinces: list});
      if(r.error){ toast(r.error, true); return; }
      const nwarns = (r.warnings || []).slice();
      if(staleWarn) nwarns.unshift(staleWarn);
      toast((list.length ? ('连接限制已保存：仅 ' + list.join('、')) : '连接限制已关闭') + (nwarns.length ? '；警告：' + nwarns.join('；') : ''), !!nwarns.length);
      if(r.province_db) nodeProvDB = r.province_db;
      if(typeof nodesState !== 'undefined' && r.province_db) nodesState.province_db = r.province_db;
      if(r.province_settings){ nodeProvSettings = r.province_settings; if(typeof nodesState !== 'undefined') nodesState.province_settings = nodeProvSettings; }
      closeModal('nodeprov');
      openNodeSheet(cur.file);
      loadNodes(true);
    }finally{
      nodeProvSaving = false;
      if(btn && btn.isConnected !== false){
        btn.textContent = btnText;
        // 恢复可用状态：被拦节点仍按 renderNodeProvBox 的口径禁用。
        if(nodeProvMode === 'port') btn.disabled = false;
        else if(nodeProvCur) btn.disabled = !!(nodeProvCur.province_limit_block || '') && !(nodeProvSel.size === 0 && (nodeProvCur.allowed_provinces || []).length > 0);
        else btn.disabled = false;
      }
    }
  };
}

function openNodeProvBox(n){
  nodeProvMode = 'node';
  nodeProvPort = 0;
  nodeProvRisk = '';
  nodeProvTouched = false;
  nodeProvCur = n;
  nodeProvSel = new Set(n.allowed_provinces || []);
  nodeProvDB = n.province_db || (typeof nodesState !== 'undefined' && nodesState.province_db) || null;
  nodeProvSettings = n.province_settings || (typeof nodesState !== 'undefined' && nodesState.province_settings) || {offline_only: false, official_sources_only: false};
  $('#nodeprovtitle').textContent = '连接限制 · ' + (n.tag || n.file);
  renderNodeProvBox();
  bindNodeProvFooter();
  openModal('nodeprov');
}

// #fwmanage「连接地区限制」按钮：以按端口模式打开 #nodeprov。
async function openNodeProvBoxForPort(port, risk){
  port = Number(port) || 0;
  nodeProvMode = 'port';
  nodeProvPort = port;
  nodeProvRisk = risk || '';
  nodeProvTouched = false;
  nodeProvCur = null;
  const e = (typeof fwAllowedEntry === 'function' && fwAllowedEntry(port)) || {};
  nodeProvSel = new Set(e.allowed_provinces || []);
  nodeProvDB = (typeof sysState !== 'undefined' && sysState && sysState.province_db) || (typeof nodesState !== 'undefined' && nodesState && nodesState.province_db) || null;
  nodeProvSettings = (typeof sysState !== 'undefined' && sysState && sysState.province_settings) || (typeof nodesState !== 'undefined' && nodesState && nodesState.province_settings) || {offline_only: false, official_sources_only: false};
  $('#nodeprovtitle').textContent = '连接地区限制 · 端口 ' + port;
  renderNodeProvBox();
  bindNodeProvFooter();
  openModal('nodeprov');
  // 离线库状态 / 全局开关 / 当前已选省份以服务端为准，异步补齐（不阻塞弹窗打开）；
  // 用户在请求回来前已经点过省份的不覆盖他的选择。
  try{
    const d = await api('/api/firewall/provinces');
    if(nodeProvMode !== 'port' || nodeProvPort !== port) return;
    if(d && !d.error){
      let changed = false;
      if(d.province_db){ nodeProvDB = d.province_db; changed = true; }
      if(Array.isArray(d.nginx_ports)){ nodeProvNginxPorts = d.nginx_ports; changed = true; }
      if(d.port_province_modes){ nodeProvModes = d.port_province_modes; changed = true; }
      if(d.province_settings){ nodeProvSettings = d.province_settings; changed = true; }
      if(!nodeProvTouched && d.port_provinces && typeof d.port_provinces === 'object' && Object.prototype.hasOwnProperty.call(d.port_provinces, String(port))){
        nodeProvSel = new Set(d.port_provinces[String(port)] || []);
        changed = true;
      }
      if(changed) renderNodeProvBox();
    }
  }catch(err){}
}

// CDN/隧道弹窗里的操作：成功后关弹窗、刷新节点面板。
async function nodeAct(path, body, okText, file, btn){
  const d = await withBusy(btn, () => postJSON(path, body));
  if(d.error){ toast(d.error, true); return d; }
  toast(okText);
  closeModal('cdnbox'); closeModal('tunbox');
  openNodeSheet(file); loadNodes(true);
  return d;
}

// CDN 弹窗内容：已开的 CDN 列表 + 域名下拉 + 前缀 + 开启按钮；凭证也在这个窗口里填。
function cdnBoxHTML(n){
  const cdn = (n.cdn_domains || []).map(d =>
    '<div class="drow"><span class="grow">' + esc(d) + '</span>'
    + '<button class="danger" data-delcdn="' + esc(d) + '">删除</button></div>').join('');
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>Cloudflare 凭证</h3><div class="fgrp">' + cfSavedCredSelectHTML('nCDN') + '</div><div class="fgrp">' + cfOnceHTML('nCDN') + '</div></div>'
    + '<div class="sec"><h3>已开的 CDN</h3><div class="fgrp">' + (cdn || '<div class="hintline">还没有开 CDN</div>') + '</div></div>'
    + '<div class="sec"><h3>开新的 CDN</h3><div class="fgrp">'
    + '<div class="row2"><label class="field"><span>Cloudflare 域名</span><select id="nCDNZone"><option value="">加载中…</option></select></label>'
    + '<label class="field"><span>前缀（留空用根域名）</span><input id="nCDNPrefix" type="text" placeholder="cdn"></label></div>'
    + '<div class="rowbtn"><button class="primary" id="nCDNOn">开启 CDN</button></div></div></div>';
}

async function openCDNBox(n){
  // 打开前重拉一次凭证列表（与续期弹窗同款做法），免得在别处刚加的凭证这里看不到
  const store = await api('/api/cf/creds').catch(e => { toast('读取凭证列表失败：' + String((e && e.message) || e), true); return {}; });
  if(store && store.creds) infraState.cfCreds = store;
  $('#cdtitle').textContent = 'CDN · ' + n.tag;
  $('#cdnbody').innerHTML = cdnBoxHTML(n);
  bindCDNBox(n);
  openModal('cdnbox');
}

function bindCDNBox(n){
  const file = n.file;
  document.querySelectorAll('#cdnbody [data-delcdn]').forEach(b => {
    b.onclick = async () => {
      const dom = b.dataset.delcdn;
      if(!(await confirmBox('删掉 CDN ' + dom + '？会同时删 Cloudflare 的回源规则和 DNS。'))) return;
      const cred = cfCredRequestBody('nCDN');
      if(!cred) return toast('先选一个凭证', true);
      nodeAct('/api/nodes/cdn', Object.assign({file, action: 'disable', domain: dom}, cred), 'CDN 已删除', file, b);
    };
  });
  if($('#nCDNLoad')) $('#nCDNLoad').onclick = e => withBusy((e && e.currentTarget), () => cfCredLoadZones('nCDN', ['#nCDNZone']));
  if($('#nCDNCred')) $('#nCDNCred').onchange = () => cfCredLoadZones('nCDN', ['#nCDNZone'], true);
  loadZoneSelectOnOpen('nCDN', '#nCDNZone');
  if($('#nCDNOn')) $('#nCDNOn').onclick = async e => {
    const zone = $('#nCDNZone').value;
    if(!zone) return toast('先选 Cloudflare 域名', true);
    const cred = cfCredRequestBody('nCDN');
    if(!cred) return toast('先选一个凭证', true);
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/nodes/cdn', Object.assign({file, action: 'enable', zone, prefix: $('#nCDNPrefix').value.trim()}, cred)));
    clearCFOnce('nCDN');
    if(d.error) return toast(d.error, true);
    toast('CDN 已开：' + (d.domain || ''));
    if(d.warning) setTimeout(() => toast(d.warning, true), 1200);
    closeModal('cdnbox');
    openNodeSheet(file); loadNodes(true);
  };
}

// 隧道弹窗内容：域名下拉 + 前缀 + 开启按钮；凭证也在这个窗口里填。
function tunBoxHTML(n){
  return '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>Cloudflare 凭证</h3><div class="fgrp">' + cfSavedCredSelectHTML('nTun') + '</div><div class="fgrp">' + cfOnceHTML('nTun') + '</div></div>'
    + '<div class="sec"><h3>开固定隧道</h3><div class="fgrp">'
    + '<div class="row2"><label class="field"><span>域名</span><select id="nTunZone"><option value="">加载中…</option></select></label>'
    + '<label class="field"><span>前缀（留空用根域名）</span><input id="nTunPrefix" type="text" placeholder="node"></label></div>'
    + '<div class="rowbtn"><button class="primary" id="nTunOn">开启隧道</button></div></div></div>';
}

async function openTunBox(n){
  // 打开前重拉一次凭证列表（与续期弹窗同款做法），免得在别处刚加的凭证这里看不到
  const store = await api('/api/cf/creds').catch(e => { toast('读取凭证列表失败：' + String((e && e.message) || e), true); return {}; });
  if(store && store.creds) infraState.cfCreds = store;
  $('#tuntitle').textContent = '固定隧道 · ' + n.tag;
  $('#tunbody').innerHTML = tunBoxHTML(n);
  bindTunBox(n);
  openModal('tunbox');
}

function bindTunBox(n){
  const file = n.file;
  if($('#nTunLoad')) $('#nTunLoad').onclick = e => withBusy((e && e.currentTarget), () => cfCredLoadZones('nTun', ['#nTunZone']));
  if($('#nTunCred')) $('#nTunCred').onchange = () => cfCredLoadZones('nTun', ['#nTunZone'], true);
  loadZoneSelectOnOpen('nTun', '#nTunZone');
  if($('#nTunOn')) $('#nTunOn').onclick = async e => {
    const zone = $('#nTunZone').value;
    if(!zone) return toast('先选 Cloudflare 域名', true);
    const cred = cfCredRequestBody('nTun');
    if(!cred) return toast('先选一个凭证', true);
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/nodes/tunnel', Object.assign({file, zone, prefix: $('#nTunPrefix').value.trim()}, cred)));
    clearCFOnce('nTun');
    if(d.error) return toast(d.error, true);
    toast('隧道已开：' + (d.domain || ''));
    closeModal('tunbox');
    openNodeSheet(file); loadNodes(true);
  };
}

// ---- Cloudflare 管理（v1.5.33）：顶部 CF 按钮打开的弹窗，脚本 manage_cf()
// 的面板版，共 6 项：查看隧道、添加隧道路由、添加/删除 DNS 解析、
// 新建/删除回源规则。顶部是凭证选择器（已保存的命名凭证，可切换；
// 6 项都用当前选中的凭证调 API，切凭证后列表跟着重拉）。凭证选择与
// 传递复用 CDN/隧道弹窗那套：cfSavedCredSelectHTML + cfCredRequestBody
//（cred_id）；没有已保存凭证时提示先去设置凭证。
// 凭证选择器用到的 infraState.cfCreds 在打开弹窗前重拉一次（与开 CDN
// 弹窗同款做法），免得在别处刚加的凭证这里看不到。
// v1.5.34：CF 管理改成两级结构——顶层是凭证选择器 + 隧道管理 / DNS 管理 /
// 回源管理三个按钮；点进子页再做具体的事。凭证只在顶层选，子页里不重复放。
// 切换凭证后当前页按新凭证重拉。
let cfmTunnels = [];
let cfmPage = 'home'; // home | tunnels | dns | origin
let cfmTunDetailId = ''; // 隧道管理弹窗里正在管理的隧道 id（v1.5.36：原来是页面内展开）
let cfmZoneNames = []; // 当前凭证下的域名（路由加域名下拉 / DNS 域名列表共用）
let cfmZonesPromise = null;
let cfmDNSZone = ''; // DNS 管理页里点进的域名
let cfmDNSRecords = []; // 当前域名下的解析记录（改小黄云/填修改表单用）
let cfmDNSEditID = ''; // 正在修改的记录 id（空 = 新增）
let cfmServerIP = '';
// v1.7.70：回源管理支持点「管理」编辑/删除单条规则。
let cfmORRules = []; // 当前回源列表的规则（含 zone），点「管理」时按 zone+index 取回显
let cfmORMode = 'new'; // #cfmornew 弹窗模式：new 新建 | edit 管理
let cfmOREditRule = null; // 管理中的规则：{zone, index, id, domain, expression, ...}
let cfmORReloadFn = null; // 保存/删除后刷新当前来源的列表（全部汇总或按域名回退）

// v1.7.70：顶部凭证下拉移到 #cfmanage 的 .head（见 cfmHeadCredHTML），
// #cfmbody 里不再放 .cfcred 卡片，直接渲染三栏导航与子页，给手机省出竖向空间。
function cfManageBoxHTML(){
  const named = ((typeof infraState !== 'undefined' && infraState.cfCreds && infraState.cfCreds.creds) || []);
  if(!named.length){
    return '<div class="cfempty"><b>还没有已保存的凭证</b><span>先在「设置」里添加 Cloudflare API 凭证，再回来管理隧道、DNS 与回源规则。</span></div>';
  }
  return '<div class="cfnav">'
    + '<button class="primary" id="cfmNavTun"><b>隧道管理</b><small>Tunnel · 路由</small></button>'
    + '<button class="primary" id="cfmNavDNS"><b>DNS 管理</b><small>解析 · SSL</small></button>'
    + '<button class="primary" id="cfmNavOR"><b>回源管理</b><small>Origin 规则</small></button>'
    + '</div>'
    + '<div id="cfmPage"></div>';
}

// 切凭证时 +1；旧凭证发出、晚回来的响应丢掉，不渲染到新凭证的页面上。
let cfmGen = 0;
async function cfmPost(path, body){
  const gen = cfmGen;
  const d = await postJSON(path, body);
  return gen === cfmGen ? d : null;
}

// 发 CF 管理请求时的凭证字段：用当前选中的已保存凭证（cred_id）。
// 没选到返回 null，调用方先报“先选一个凭证”。
function cfmCredBody(){
  const body = cfCredRequestBody('cfm');
  if(!body) toast('先选一个凭证', true);
  return body;
}

async function openCFManage(){
  const store = await api('/api/cf/creds').catch(e => { toast('读取凭证列表失败：' + String((e && e.message) || e), true); return {}; });
  if(store && store.creds) infraState.cfCreds = store;
  cfmServerIP = ''; // 回源规则里用的是当前 VPS 的公网 IP，切了 VPS 不能留着上一台的
  cfmPage = 'home';
  const hc = $('#cfmHeadCred');
  if(hc) hc.innerHTML = cfmHeadCredHTML();
  $('#cfmbody').innerHTML = cfManageBoxHTML();
  bindCFManage();
  openModal('cfmanage');
  try{ const s = await api('/api/cf/manage/server-ip'); if(s.ip) cfmServerIP = s.ip; }catch(e){}
}

function cfmTunStatusTag(status){
  switch(status){
    case 'healthy': return tag('ok', '正常');
    case 'degraded': return tag('warn', '异常');
    case 'down': return tag('bad', '离线');
    case 'inactive': return tag('', '未运行');
    default: return tag('', status || '未知');
  }
}

// v1.7.70：未运行隧道显示已停止多久（conns_inactive_at 距现在的易读中文）。
// 没有 conns_inactive_at（创建后从未连上）显示“从未连接”。
function cfmStoppedText(t){
  if(!t || t.status !== 'inactive') return '';
  const ts = t.conns_inactive_at;
  const ms = ts ? Date.parse(ts) : NaN;
  if(!isFinite(ms) || ms <= 0) return '从未连接';
  const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if(d >= 1) return '已停止 ' + d + ' 天' + (h ? ' ' + h + ' 小时' : '');
  if(h >= 1) return '已停止 ' + h + ' 小时' + (m ? ' ' + m + ' 分钟' : '');
  if(m >= 1) return '已停止 ' + m + ' 分钟';
  return '已停止 不到 1 分钟';
}

// v1.7.70：字节数格式化（B / KB / MB / GB / TB）。
function cfmFmtBytes(n){
  n = Number(n);
  if(!isFinite(n) || n < 0) return '';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while(n >= 1024 && i < units.length - 1){ n /= 1024; i++; }
  if(i === 0) return Math.round(n) + ' B';
  let s = (n >= 100 ? n.toFixed(1) : n.toFixed(2)).replace(/\.?0+$/, '');
  return s + ' ' + units[i];
}

// v1.7.70：隧道卡片里的 24h 流量行；没绑域名不显示，无权限/查询失败优雅标出。
// 出口 IP 已经去重，只有一个唯一 IP 且原始连接数 >1 时附上“（N 条连接）”。
function cfmTunTrafficHTML(t){
  const hosts = (t && t.hostnames) || [];
  if(!hosts.length) return '';
  if(t.traffic_error) return '<div class="cfkv"><span>24h 流量</span><b class="dim">' + esc(t.traffic_error) + '</b></div>';
  if(t.traffic_24h_bytes === undefined || t.traffic_24h_bytes === null || Number(t.traffic_24h_bytes) < 0)
    return '<div class="cfkv"><span>24h 流量</span><b class="dim">—</b></div>';
  return '<div class="cfkv"><span>24h 流量</span><b>' + esc(cfmFmtBytes(t.traffic_24h_bytes)) + '</b></div>';
}

function cfmTunConnText(t){
  const conns = (t && t.connections) || [];
  if(!conns.length) return '';
  let s = conns.join('、');
  const n = Number((t && t.conn_count) || 0);
  if(conns.length === 1 && n > 1) s += '（' + n + ' 条连接）';
  return s;
}

// ---- 子页切换 ----

function cfmShowPage(page){
  cfmPage = page;
  const box = $('#cfmPage');
  if(!box) return;
  if(page === 'tunnels'){
    box.innerHTML = cfmTunPageHTML();
    bindTunPage();
    cfmLoadTunnels();
  } else if(page === 'dns'){
    box.innerHTML = cfmDNSPageHTML();
    bindDNSPage();
    cfmLoadDNSZones();
  } else if(page === 'origin'){
    box.innerHTML = cfmORPageHTML();
    bindOriginPage();
    cfCredLoadZones('cfm', ['#cfmORZone'], true);
    cfmLoadOriginAll();
  } else {
    box.innerHTML = '';
  }
}

function bindCFManage(){
  const cred = $('#cfmCred');
  if(cred) cred.onchange = () => {
    // 切凭证后当前页按新凭证重拉（子页里没有单独的凭证选择器）。
    // 隧道管理弹窗关掉，免得还显示旧凭证的隧道与路由。
    cfmGen++;
    cfmZonesPromise = null; cfmZoneNames = [];
    cfmTunDetailId = ''; cfmDNSZone = ''; cfmDNSRecords = []; cfmDNSEditID = '';
    closeModal('cfmtundetail'); closeModal('cfmtunroute');
    if(cfmPage === 'tunnels') cfmLoadTunnels();
    else if(cfmPage === 'dns' || cfmPage === 'origin') cfmShowPage(cfmPage);
  };
  const nav = (id, page) => { const b = $(id); if(b) b.onclick = () => cfmShowPage(page); };
  nav('#cfmNavTun', 'tunnels');
  nav('#cfmNavDNS', 'dns');
  nav('#cfmNavOR', 'origin');
}

// ---- 隧道管理页 ----
// v1.5.35：顶部按钮顺序改成 返回、刷新、添加隧道；点“添加隧道”弹 #cfmtunnew
// 弹窗填名字（原来是页面内嵌的输入框 + 按钮）。
function cfmTunPageHTML(){
  return '<div class="cfsec-head"><h3>隧道管理</h3><span class="cfhint">列表缓存 3 分钟</span></div>'
    + '<div class="cftoolbar"><button id="cfmTunBack">‹ 返回</button><button id="cfmTunRefresh">刷新</button><button class="primary" id="cfmTunCreate">添加隧道</button></div>'
    + '<div class="dlist cf-list" id="cfmTunList"><div class="hintline">加载中…</div></div>';
}

function bindTunPage(){
  const back = $('#cfmTunBack');
  if(back) back.onclick = () => cfmShowPage('home');
  const ref = $('#cfmTunRefresh');
  if(ref) ref.onclick = e => withBusy((e && e.currentTarget), () => cfmLoadTunnels(true));
  const create = $('#cfmTunCreate');
  if(create) create.onclick = () => {
    const input = $('#cfmTunNewName');
    if(input) input.value = '';
    openModal('cfmtunnew');
  };
  const submit = $('#cfmTunNewSubmit');
  if(submit) submit.onclick = e => withBusy((e && e.currentTarget), cfmCreateTunnel);
  // 添加路由弹窗是 web.go 里的静态弹窗，提交与手动输入切换也在这里绑一次
  //（bindTunPage 每次进隧道页都会跑，onclick 赋值是覆盖，不会重复绑）。
  const routeSubmit = $('#cfmRouteAddSubmit');
  if(routeSubmit) routeSubmit.onclick = e => withBusy((e && e.currentTarget), () => cfmAddTunRoute(cfmTunDetailId));
  const routeManual = $('#cfmRouteManual');
  if(routeManual) routeManual.onclick = () => cfmRouteModeToggle();
}

async function cfmCreateTunnel(){
  const input = $('#cfmTunNewName');
  const name = input ? input.value.trim() : '';
  if(!name) return toast('先填隧道名', true);
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/tunnel-create', Object.assign({name}, cred));
  if(d.error) return toast(d.error, true);
  toast('Tunnel 已新建：' + (d.name || name));
  if(input) input.value = '';
  closeModal('cfmtunnew');
  cfmLoadTunnels();
}

async function cfmLoadTunnels(refresh){
  const body = cfmCredBody();
  if(!body) return;
  if(refresh) body.refresh = true; // 点刷新强制重查，绕过后端短时缓存
  const list = $('#cfmTunList');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const d = await cfmPost('/api/cf/manage/tunnels', body);
  if(!d) return;
  if(d.error){ if(list) list.innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  cfmTunnels = d.tunnels || [];
  if(!list) return;
  if(!cfmTunnels.length){ list.innerHTML = '<div class="hintline">暂无 Cloudflare Tunnel。</div>'; return; }
  list.innerHTML = cfmTunnels.map(t => {
    const hosts = t.hostnames || [];
    const connText = cfmTunConnText(t);
    const stopped = cfmStoppedText(t);
    let rows = '';
    if(stopped) rows += '<div class="cfkv"><span>停机时长</span><b>' + esc(stopped) + '</b></div>';
    if(hosts.length) rows += '<div class="cfkv"><span>域名</span><b>' + esc(hosts.join('、')) + '</b></div>';
    rows += cfmTunTrafficHTML(t);
    if(connText) rows += '<div class="cfkv"><span>出口 IP</span><b class="mono">' + esc(connText) + '</b></div>';
    if(t.ingress_error) rows += '<div class="cfkv cfkv-bad"><span>路由</span><b>路由读取失败：' + esc(t.ingress_error) + '</b></div>';
    if(!rows) rows = '<div class="hintline">暂无路由域名</div>';
    return '<div class="cfitem"><div class="cfitem-head"><div class="cfitem-title">' + esc(t.name) + '</div>'
      + cfmTunStatusTag(t.status) + '</div>'
      + '<div class="cfid mono">' + esc(t.id || '') + '</div>'
      + '<div class="cfitem-body">' + rows + '</div>'
      + '<div class="cfitem-acts">'
      + '<button data-cfmtun-manage="' + esc(t.id) + '">管理</button>'
      + '<button class="danger" data-cfmtun-del="' + esc(t.id) + '" data-cfmtun-name="' + esc(t.name) + '">删除</button></div></div>';
  }).join('');
  list.querySelectorAll('[data-cfmtun-manage]').forEach(b => {
    b.onclick = () => cfmOpenTunDetail(b.dataset.cfmtunManage);
  });
  list.querySelectorAll('[data-cfmtun-del]').forEach(b => {
    b.onclick = () => withBusy(b, () => cfmDeleteTunnel(b.dataset.cfmtunDel, b.dataset.cfmtunName));
  });
}

// v1.5.36：每条隧道行后面的“管理”点开后弹 #cfmtundetail 弹窗（原来是页面内展开详情）。
// 弹窗里是该隧道的路由列表与添加路由 / 删除隧道按钮；添加路由的表单在 #cfmtunroute 弹窗里。
function cfmOpenTunDetail(tid){
  const t = (cfmTunnels || []).find(x => x.id === tid);
  if(!t) return toast('找不到这个隧道', true);
  cfmTunDetailId = tid;
  const title = $('#cfmTunDetailTitle');
  if(title) title.textContent = t.name || tid;
  const box = $('#cfmTunDetailBody');
  if(!box) return;
  box.innerHTML = cfmTunDetailHTML(t);
  const addBtn = $('#cfmTunRouteOpen');
  if(addBtn) addBtn.onclick = () => { cfmRouteResetForm(); openModal('cfmtunroute'); };
  const delBtn = $('#cfmTunDetailDel');
  if(delBtn) delBtn.onclick = e => withBusy((e && e.currentTarget), () => cfmDeleteTunnel(tid, t.name || tid));
  openModal('cfmtundetail');
  cfmEnsureZones().then(() => cfmLoadTunRoutes(tid));
}

// 隧道管理弹窗里的内容：路由列表 + 添加路由 / 删除隧道按钮。
function cfmTunDetailHTML(t){
  const stopped = cfmStoppedText(t);
  const connText = cfmTunConnText(t);
  return '<div class="cfcard"><div class="cfitem-head"><div class="cfitem-title">隧道信息</div>' + cfmTunStatusTag(t.status) + '</div>'
    + '<div class="cfkv"><span>隧道 ID</span><b class="mono">' + esc(t.id || '') + '</b></div>'
    + (stopped ? '<div class="cfkv"><span>停机时长</span><b>' + esc(stopped) + '</b></div>' : '')
    + (connText ? '<div class="cfkv"><span>出口 IP</span><b class="mono">' + esc(connText) + '</b></div>' : '')
    + cfmTunTrafficHTML(t) + '</div>'
    + '<div class="cfsec-head"><h3>路由</h3></div>'
    + '<div class="dlist cf-list" id="cfmTunDetailRoutes"><div class="hintline">加载中…</div></div>'
    + '<div class="cfactions"><button class="primary" id="cfmTunRouteOpen">添加路由</button>'
    + '<button class="danger" id="cfmTunDetailDel">删除隧道</button></div>';
}

function cfmRouteZoneOptions(){
  if(!cfmZoneNames.length) return '<option value="">这个凭证下没有域名</option>';
  return cfmZoneNames.map(z => '<option>' + esc(z) + '</option>').join('');
}

// 当前凭证下的域名（只读一次，切凭证后清空重读）；取不到返回空数组，调用方用手动输入兜底。
function cfmEnsureZones(){
  if(cfmZonesPromise) return cfmZonesPromise;
  cfmZonesPromise = (async () => {
    const body = cfCredRequestBody('cfm');
    if(!body) return [];
    const d = await cfmPost('/api/cf/zones', body);
    if(!d){ cfmZonesPromise = null; return []; }
    // 失败清缓存：不然失败的 Promise 被记住，切凭证前每次打开都重复失败。
    if(d.error){ cfmZonesPromise = null; toast(d.error, true); return []; }
    cfmZoneNames = (d.zones || []).map(z => z.name || z);
    return cfmZoneNames;
  })();
  return cfmZonesPromise;
}

async function cfmLoadTunRoutes(tid){
  const body = cfmCredBody();
  if(!body) return;
  const list = $('#cfmTunDetailRoutes');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const d = await cfmPost('/api/cf/manage/tunnel-ingress', Object.assign({tunnel_id: tid}, body));
  if(!d) return;
  if(d.error){ if(list) list.innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  if(!list) return;
  const routes = d.routes || [];
  if(!routes.length){ list.innerHTML = '<div class="hintline">这个隧道还没有路由。</div>'; return; }
  list.innerHTML = routes.map(r =>
    '<div class="cfitem cfitem-route"><div class="cfitem-head"><div class="cfitem-title mono grow">' + esc(r.hostname) + esc(r.path || '') + '</div></div>'
    + '<div class="cfval mono">→ ' + esc(r.service || '') + '</div>'
    + '<div class="cfitem-acts solo"><button class="danger" data-cfmroutedel="' + esc(r.hostname) + '" data-cfmroutepath="' + esc(r.path || '/') + '">删除</button></div></div>').join('');
  list.querySelectorAll('[data-cfmroutedel]').forEach(b => {
    b.onclick = () => withBusy(b, () => cfmDeleteTunRoute(tid, b.dataset.cfmroutedel, b.dataset.cfmroutepath));
  });
}

// 添加路由弹窗的表单：域名下拉用当前凭证的 zones 现填，取不到就手动输入。
function cfmRouteResetForm(){
  const zoneEl = $('#cfmRouteZone');
  if(zoneEl) zoneEl.innerHTML = cfmRouteZoneOptions();
  const subEl = $('#cfmRouteSub'); if(subEl) subEl.value = '';
  const hostEl = $('#cfmRouteHost'); if(hostEl) hostEl.value = '';
  const pathEl = $('#cfmRoutePath'); if(pathEl) pathEl.value = '';
  const portEl = $('#cfmRoutePort'); if(portEl) portEl.value = '';
  const httpsEl = $('#cfmRouteHTTPS'); if(httpsEl) httpsEl.value = 'http';
  const manual = !cfmZoneNames.length;
  const pick = $('#cfmRouteDomainPick'); if(pick) pick.hidden = manual;
  const man = $('#cfmRouteDomainManual'); if(man) man.hidden = !manual;
  const btn = $('#cfmRouteManual'); if(btn) btn.textContent = manual ? '用下拉选域名' : '手动输入完整域名';
  if(zoneEl) dselSync(zoneEl);
}

// 添加路由的域名输入在下拉选域名与手动输入之间切换。
function cfmRouteModeToggle(){
  const pick = $('#cfmRouteDomainPick');
  const manual = $('#cfmRouteDomainManual');
  const btn = $('#cfmRouteManual');
  if(!pick || !manual) return;
  const toManual = manual.hidden;
  manual.hidden = !toManual;
  pick.hidden = toManual;
  if(btn) btn.textContent = toManual ? '用下拉选域名' : '手动输入完整域名';
}

async function cfmAddTunRoute(tid){
  const manualEl = $('#cfmRouteDomainManual');
  const manual = !!(manualEl && !manualEl.hidden);
  let host = '';
  if(manual){
    const input = $('#cfmRouteHost');
    host = input ? input.value.trim() : '';
  } else {
    const zoneEl = $('#cfmRouteZone');
    const subEl = $('#cfmRouteSub');
    const zone = zoneEl ? zoneEl.value : '';
    const sub = subEl ? subEl.value.trim().replace(/^\.+|\.+$/g, '') : '';
    if(!zone) return toast('先选域名', true);
    host = sub ? sub + '.' + zone : zone;
  }
  const pathEl = $('#cfmRoutePath');
  const portEl = $('#cfmRoutePort');
  const httpsEl = $('#cfmRouteHTTPS');
  const path = pathEl ? pathEl.value.trim() : '';
  const port = portEl ? Number(portEl.value) : 0;
  if(!host) return toast('先填域名', true);
  if(!port) return toast('先填回源端口', true);
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/tunnel-route', Object.assign({tunnel_id: tid, hostname: host, path, port, https: httpsEl && httpsEl.value === 'https'}, cred));
  if(d.error) return toast(d.error, true);
  toast('隧道路由已添加：' + (d.hostname || host));
  closeModal('cfmtunroute');
  cfmLoadTunRoutes(tid);
  cfmLoadTunnels();
}

async function cfmDeleteTunRoute(tid, hostname, path){
  if(!(await confirmBox('删掉路由 ' + hostname + (path && path !== '/' ? path : '') + '？该域名无其他路由时一并删 DNS。'))) return;
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/tunnel-route-delete', Object.assign({tunnel_id: tid, hostname, path}, cred));
  if(d.error) return toast(d.error, true);
  if(d.dns_warn) toast('路由已删，但 DNS 没清掉：' + d.dns_warn, true);
  else toast('路由已删除');
  cfmLoadTunRoutes(tid);
  cfmLoadTunnels();
}

async function cfmDeleteTunnel(tid, name){
  if(!(await confirmBox('删掉 Tunnel ' + name + '？会同时删掉它下面的所有路由和指向它的 DNS 解析，删了就没了。'))) return;
  const cred = cfmCredBody();
  if(!cred) return;
  let d = await postJSON('/api/cf/manage/tunnel-delete', Object.assign({tunnel_id: tid}, cred));
  if(d.error && d.error.includes('本机 cloudflared 正在用')){
    if(!(await confirmBox('本机正在用隧道 ' + name + '，仍然删除？'))) return;
    d = await postJSON('/api/cf/manage/tunnel-delete', Object.assign({tunnel_id: tid, force: true}, cred));
  }
  if(d.error) return toast(d.error, true);
  if(cfmTunDetailId === tid){ cfmTunDetailId = ''; closeModal('cfmtundetail'); }
  if(d.dns_failed && d.dns_failed.length) toast('Tunnel 已删除，但以下域名的 DNS 没清掉：' + d.dns_failed.join('、'), true);
  else toast('Tunnel 已删除');
  cfmLoadTunnels();
}

// ---- DNS 管理页 ----
// v1.5.35：域名行后面的“管理”点开后弹 #cfmdnsdetail 弹窗（原来是页面内嵌详情）；
// 弹窗里新增解析、修改解析也都弹 #cfmdnsform 弹窗（原来是详情页内嵌表单）。

function cfmDNSPageHTML(){
  return '<div class="cfsec-head"><h3>DNS 管理</h3><span class="cfhint">列表缓存 3 分钟</span></div>'
    + '<div class="cftoolbar"><button id="cfmDNSBack">‹ 返回</button><button id="cfmDNSRefresh">刷新</button></div>'
    + '<div class="dlist cf-list" id="cfmDNSZoneList"><div class="hintline">加载中…</div></div>';
}

function bindDNSPage(){
  const back = $('#cfmDNSBack');
  if(back) back.onclick = () => cfmShowPage('home');
  const ref = $('#cfmDNSRefresh');
  // 详情已改成弹窗，关掉后刷新只重拉域名列表（弹窗开着时后面的刷新点不到）。
  if(ref) ref.onclick = e => { cfmDNSZone = ''; withBusy((e && e.currentTarget), () => cfmLoadDNSZones(true)); };
}

// DNS 管理先列出当前凭证下的所有域名，点进一个域名再管它的解析与 SSL。
async function cfmLoadDNSZones(refresh){
  const body = cfmCredBody();
  if(!body) return;
  if(refresh){ body.refresh = true; cfmZonesPromise = null; }
  const list = $('#cfmDNSZoneList');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const d = await cfmPost('/api/cf/zones', body);
  if(!d) return;
  if(d.error){ if(list) list.innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  const zones = (d.zones || []).map(z => z.name || z);
  if(!list) return;
  if(!zones.length){ list.innerHTML = '<div class="hintline">这个凭证下没有域名。</div>'; return; }
  list.innerHTML = zones.map(z =>
    '<div class="cfitem cfitem-inline"><div class="cfitem-title mono grow">' + esc(z) + '</div>'
    + '<button data-cfmdnszone="' + esc(z) + '">管理</button></div>').join('');
  list.querySelectorAll('[data-cfmdnszone]').forEach(b => {
    b.onclick = () => cfmOpenDNSZone(b.dataset.cfmdnszone);
  });
}

async function cfmOpenDNSZone(zone){
  cfmDNSZone = zone;
  cfmDNSEditID = '';
  const title = $('#cfmDNSDetailTitle');
  if(title) title.textContent = zone;
  const box = $('#cfmDNSDetailBody');
  if(!box) return;
  box.innerHTML = cfmDNSZoneDetailHTML(zone);
  bindDNSZoneDetail();
  openModal('cfmdnsdetail');
  cfmLoadZoneSSL();
  cfmLoadDNSRecords();
}

// 域名详情（SSL 设置 + 解析记录列表）现在渲染进 #cfmdnsdetail 弹窗的 body；
// 新增/修改解析的表单搬到 #cfmdnsform 弹窗里，这里只留一个“新增解析”按钮。
function cfmDNSZoneDetailHTML(zone){
  return '<div class="cfitem cfitem-zone"><div class="cfitem-head"><div class="cfitem-title mono grow">' + esc(zone) + '</div>'
    + '<span class="badge acc">SSL：<span id="cfmZoneSSLNow">读取中…</span></span></div>'
    + '<div class="cfsslrow"><label class="field"><span>SSL/TLS 加密模式</span><select id="cfmZoneSSL">'
    + '<option value="off">关闭</option><option value="flexible">灵活</option>'
    + '<option value="full">完全</option><option value="strict">完全（严格）</option>'
    + '</select></label><button class="primary" id="cfmZoneSSLSet">保存 SSL 模式</button></div></div>'
    + '<div class="cfsec-head"><h3>解析记录</h3><span class="cfhint">缓存 3 分钟</span></div>'
    + '<div class="cftoolbar"><button id="cfmDNSRecRefresh">刷新</button><button class="primary" id="cfmDNSRecNew">新增解析</button></div>'
    + '<div class="dlist cf-list" id="cfmDNSRecList"><div class="hintline">加载中…</div></div>';
}

function bindDNSZoneDetail(){
  const sslSet = $('#cfmZoneSSLSet');
  if(sslSet) sslSet.onclick = e => withBusy((e && e.currentTarget), cfmSetZoneSSL);
  const recNew = $('#cfmDNSRecNew');
  if(recNew) recNew.onclick = () => { cfmDNSResetForm(); openModal('cfmdnsform'); };
  const recRef = $('#cfmDNSRecRefresh');
  if(recRef) recRef.onclick = e => withBusy((e && e.currentTarget), async () => {
    await Promise.all([cfmLoadZoneSSL(), cfmLoadDNSRecords(true)]);
  });
  const type = $('#cfmDNSRecType');
  if(type) type.onchange = () => cfmDNSSetType();
  const submit = $('#cfmDNSRecSubmit');
  if(submit) submit.onclick = e => withBusy((e && e.currentTarget), cfmDNSSubmit);
  const cancel = $('#cfmDNSRecCancel');
  if(cancel) cancel.onclick = () => { cfmDNSResetForm(); closeModal('cfmdnsform'); };
  cfmDNSSetType();
}

// SSL 模式中文名（跟 Cloudflare 官网的 SSL/TLS 加密模式一样）。
function cfmSSLLabel(mode){
  return {off: '关闭', flexible: '灵活', full: '完全', strict: '完全（严格）'}[mode] || (mode || '未知');
}

async function cfmLoadZoneSSL(){
  const body = cfmCredBody();
  if(!body || !cfmDNSZone) return;
  const d = await cfmPost('/api/cf/manage/zone-ssl', Object.assign({zone: cfmDNSZone}, body));
  if(!d) return;
  const label = $('#cfmZoneSSLNow');
  const sel = $('#cfmZoneSSL');
  if(d.error){ if(label) label.textContent = '读不到'; return; }
  if(label) label.textContent = '当前：' + cfmSSLLabel(d.ssl);
  if(sel && d.ssl){ sel.value = d.ssl; if(typeof dselSync === 'function') dselSync(sel); }
}

async function cfmSetZoneSSL(){
  const sel = $('#cfmZoneSSL');
  const mode = sel ? sel.value : '';
  if(!mode) return toast('先选 SSL 模式', true);
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/zone-ssl-set', Object.assign({zone: cfmDNSZone, ssl: mode}, cred));
  if(d.error) return toast(d.error, true);
  const label = $('#cfmZoneSSLNow');
  if(label) label.textContent = '当前：' + cfmSSLLabel(d.ssl || mode);
  toast('SSL 模式已改成' + cfmSSLLabel(d.ssl || mode));
}

function cfmTTLLabel(ttl){
  if(!ttl || ttl === 1) return '自动';
  return ttl + ' 秒';
}

// 每条解析的显示内容（MX 看优先级，SRV/CAA 看 data 里的字段）。
function cfmDNSRecordText(r){
  const data = r.data || {};
  if(r.type === 'MX') return '优先级 ' + (r.priority || 0) + ' · ' + (r.content || '');
  if(r.type === 'SRV') return (data.service || '') + '.' + (data.proto || '') + ' → ' + (data.target || '') + ':' + (data.port || '') + '（优先级 ' + (data.priority || 0) + '，权重 ' + (data.weight || 0) + '）';
  if(r.type === 'CAA') return (data.flags || 0) + ' ' + (data.tag || '') + ' "' + (data.value || '') + '"';
  return r.content || '';
}

async function cfmLoadDNSRecords(refresh){
  const body = cfmCredBody();
  if(!body || !cfmDNSZone) return;
  if(refresh) body.refresh = true; // 点刷新强制重查，绕过后端 3 分钟缓存
  const list = $('#cfmDNSRecList');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const d = await cfmPost('/api/cf/manage/dns-list', Object.assign({zone: cfmDNSZone}, body));
  if(!d) return;
  if(d.error){ if(list) list.innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  if(!list) return;
  cfmDNSRecords = d.records || [];
  if(!cfmDNSRecords.length){ list.innerHTML = '<div class="hintline">这个域名还没有解析记录。</div>'; return; }
  list.innerHTML = cfmDNSRecords.map(r => {
    const prox = ['A', 'AAAA', 'CNAME'].includes(r.type);
    return '<div class="cfitem cfitem-dns"><div class="cfitem-head">'
      + '<span class="badge acc">' + esc(r.type) + '</span>'
      + '<div class="cfitem-title mono grow">' + esc(r.name) + '</div>'
      + (prox ? (r.proxied ? tag('ok', '小黄云开启') : tag('', '小黄云关闭')) : '') + '</div>'
      + '<div class="cfval mono">→ ' + esc(cfmDNSRecordText(r)) + '</div>'
      + '<div class="cfkv"><span>TTL</span><b>' + esc(cfmTTLLabel(r.ttl)) + '</b></div>'
      + '<div class="cfitem-acts">'
      + (prox ? '<button data-cfmproxied="' + esc(r.id) + '">' + (r.proxied ? '关小黄云' : '开小黄云') + '</button>' : '')
      + '<button data-cfmdnsedit="' + esc(r.id) + '">修改</button>'
      + '<button class="danger" data-cfmdnsdel="' + esc(r.id) + '" data-cfmdnsname="' + esc(r.name) + '">删除</button></div></div>';
  }).join('');
  list.querySelectorAll('[data-cfmproxied]').forEach(b => { b.onclick = () => withBusy(b, () => cfmDNSToggleProxied(b.dataset.cfmproxied)); });
  list.querySelectorAll('[data-cfmdnsedit]').forEach(b => { b.onclick = () => cfmDNSStartEdit(b.dataset.cfmdnsedit); });
  list.querySelectorAll('[data-cfmdnsdel]').forEach(b => { b.onclick = () => withBusy(b, () => cfmDNSDeleteRec(b.dataset.cfmdnsdel, b.dataset.cfmdnsname)); });
}

// 新增/修改表单里按类型出的字段（MX 要优先级，SRV 要服务/协议/优先级/权重/端口/目标，CAA 要标志/标签/值）。
function cfmDNSFieldsHTML(type, rec){
  rec = rec || {};
  const data = rec.data || {};
  const v = (x, d) => esc(x === undefined || x === null || x === '' ? (d || '') : x);
  const input = (id, label, val, ph) => '<label class="field"><span>' + label + '</span><input id="' + id + '" type="text" value="' + v(val) + '" placeholder="' + esc(ph || '') + '" autocapitalize="off" spellcheck="false"></label>';
  const num = (id, label, val, ph) => '<label class="field"><span>' + label + '</span><input id="' + id + '" type="number" inputmode="numeric" value="' + v(val) + '" placeholder="' + esc(ph || '') + '"></label>';
  switch(type){
    case 'A': return input('cfmDNSF_Content', 'IP 地址', rec.content, '留空用本机公网 IP');
    case 'AAAA': return input('cfmDNSF_Content', 'IPv6 地址', rec.content, '2001:db8::1');
    case 'CNAME': return input('cfmDNSF_Content', '目标域名', rec.content, 'www.example.com');
    case 'TXT': return input('cfmDNSF_Content', '内容', rec.content, 'v=spf1 -all');
    case 'NS': return input('cfmDNSF_Content', '目标域名服务器', rec.content, 'ns1.example.com');
    case 'MX': return '<div class="row2">' + input('cfmDNSF_Content', '邮件服务器', rec.content, 'mail.example.com')
      + num('cfmDNSF_Priority', '优先级', rec.priority, '10') + '</div>';
    case 'SRV': return '<div class="row2">' + input('cfmDNSF_Service', '服务', data.service, '_sip')
      + input('cfmDNSF_Proto', '协议', data.proto, '_tcp') + '</div>'
      + '<div class="row2">' + input('cfmDNSF_Name', '域名', data.name || cfmSRVDomainPart(rec.name), 'example.com')
      + input('cfmDNSF_Target', '目标', data.target, 'sip.example.com') + '</div>'
      + '<div class="row2">' + num('cfmDNSF_Priority', '优先级', data.priority, '10')
      + num('cfmDNSF_Weight', '权重', data.weight, '60') + '</div>'
      + '<div class="row2">' + num('cfmDNSF_Port', '端口', data.port, '5060') + '<span></span></div>';
    case 'CAA': return '<div class="row2">' + num('cfmDNSF_Flags', '标志', data.flags, '0')
      + '<label class="field"><span>标签</span><select id="cfmDNSF_Tag">'
      + ['issue', 'issuewild', 'iodef'].map(t => '<option' + (data.tag === t ? ' selected' : '') + '>' + t + '</option>').join('')
      + '</select></label></div>'
      + input('cfmDNSF_Value', '值', data.value, 'letsencrypt.org');
    default: return input('cfmDNSF_Content', '内容', rec.content, '');
  }
}

// SRV 记录名 _sip._tcp.example.com 里拆出域名部分。
function cfmSRVDomainPart(name){
  const parts = String(name || '').split('.');
  return parts.length > 2 ? parts.slice(2).join('.') : String(name || '');
}

// 换类型时重出对应字段；只有 A/AAAA/CNAME 能开小黄云；SRV 的域名在字段里填，主机记录那行隐藏。
function cfmDNSSetType(rec){
  const type = ($('#cfmDNSRecType') && $('#cfmDNSRecType').value) || 'A';
  const wrap = $('#cfmDNSRecFields');
  if(wrap) wrap.innerHTML = cfmDNSFieldsHTML(type, rec);
  const nameWrap = $('#cfmDNSRecNameWrap');
  if(nameWrap) nameWrap.hidden = (type === 'SRV');
  const proxiedWrap = $('#cfmDNSProxiedWrap');
  if(proxiedWrap) proxiedWrap.hidden = !['A', 'AAAA', 'CNAME'].includes(type);
  if((type === 'A' || type === 'AAAA') && cfmServerIP){
    const c = $('#cfmDNSF_Content');
    if(c && !c.value) c.placeholder = cfmServerIP;
  }
}

// 记录名去掉所属域名后缀，剩主机记录部分（根域名返回空）。
function cfmDNSHostPart(name){
  if(!name) return '';
  if(name === cfmDNSZone) return '';
  const suf = '.' + cfmDNSZone;
  if(name.endsWith(suf)) return name.slice(0, -suf.length);
  return name;
}

function cfmDNSStartEdit(id){
  const rec = (cfmDNSRecords || []).find(r => r.id === id);
  if(!rec) return toast('找不到这条记录', true);
  cfmDNSEditID = id;
  const title = $('#cfmDNSFormTitle');
  if(title) title.textContent = '修改解析 · ' + rec.name;
  const type = $('#cfmDNSRecType');
  if(type){ type.value = rec.type || 'A'; if(typeof dselSync === 'function') dselSync(type); }
  const name = $('#cfmDNSRecName');
  if(name) name.value = cfmDNSHostPart(rec.name);
  const ttl = $('#cfmDNSRecTTL');
  if(ttl){ ttl.value = String(rec.ttl || 1); if(typeof dselSync === 'function') dselSync(ttl); }
  const proxied = $('#cfmDNSRecProxied');
  if(proxied){ proxied.value = rec.proxied ? '1' : '0'; if(typeof dselSync === 'function') dselSync(proxied); }
  cfmDNSSetType(rec);
  const submit = $('#cfmDNSRecSubmit');
  if(submit) submit.textContent = '保存修改';
  openModal('cfmdnsform');
}

function cfmDNSResetForm(){
  cfmDNSEditID = '';
  const title = $('#cfmDNSFormTitle');
  if(title) title.textContent = '新增解析';
  const submit = $('#cfmDNSRecSubmit');
  if(submit) submit.textContent = '新增解析';
  const type = $('#cfmDNSRecType');
  if(type){ type.value = 'A'; if(typeof dselSync === 'function') dselSync(type); }
  const name = $('#cfmDNSRecName');
  if(name) name.value = '';
  const ttl = $('#cfmDNSRecTTL');
  if(ttl){ ttl.value = '1'; if(typeof dselSync === 'function') dselSync(ttl); }
  const proxied = $('#cfmDNSRecProxied');
  if(proxied){ proxied.value = '0'; if(typeof dselSync === 'function') dselSync(proxied); }
  cfmDNSSetType();
}

// 从新增/修改表单读出请求体（SRV/CAA 的字段在 data 里）。
function cfmDNSReadForm(){
  const type = ($('#cfmDNSRecType') && $('#cfmDNSRecType').value) || 'A';
  const ttlEl = $('#cfmDNSRecTTL');
  const proxiedEl = $('#cfmDNSRecProxied');
  const body = {
    zone: cfmDNSZone, record_type: type,
    record_name: '',
    ttl: ttlEl ? Number(ttlEl.value || 1) : 1,
    proxied: !!(proxiedEl && proxiedEl.value === '1'),
  };
  const v = id => { const el = $(id); return el ? el.value.trim() : ''; };
  const n = id => { const el = $(id); return el ? Number(el.value || 0) : 0; };
  if(type === 'MX'){
    body.record_name = v('#cfmDNSRecName');
    body.content = v('#cfmDNSF_Content');
    body.priority = n('#cfmDNSF_Priority');
  } else if(type === 'SRV'){
    body.record_name = v('#cfmDNSF_Name');
    body.data = {
      service: v('#cfmDNSF_Service'), proto: v('#cfmDNSF_Proto'), name: v('#cfmDNSF_Name'),
      priority: n('#cfmDNSF_Priority'), weight: n('#cfmDNSF_Weight'),
      port: n('#cfmDNSF_Port'), target: v('#cfmDNSF_Target'),
    };
  } else if(type === 'CAA'){
    body.record_name = v('#cfmDNSRecName');
    body.data = {flags: n('#cfmDNSF_Flags'), tag: v('#cfmDNSF_Tag'), value: v('#cfmDNSF_Value')};
  } else {
    body.record_name = v('#cfmDNSRecName');
    body.content = v('#cfmDNSF_Content');
  }
  return body;
}

async function cfmDNSSubmit(){
  const body = cfmDNSReadForm();
  const editing = !!cfmDNSEditID;
  if((body.record_type === 'A' || body.record_type === 'AAAA') && !body.content && editing) return toast('先填 IP 地址', true);
  if(body.record_type !== 'SRV' && body.record_type !== 'CAA' && !body.content) return toast('先填内容', true);
  const cred = cfmCredBody();
  if(!cred) return;
  const path = editing ? '/api/cf/manage/dns-update' : '/api/cf/manage/dns-add';
  const payload = Object.assign({}, body, cred);
  if(editing) payload.record_id = cfmDNSEditID;
  const d = await postJSON(path, payload);
  if(d.error) return toast(d.error, true);
  toast(editing ? '解析已修改' : '解析已添加：' + (d.domain || ''));
  if(editing) cfmDNSResetForm();
  closeModal('cfmdnsform');
  cfmLoadDNSRecords();
}

async function cfmDNSDeleteRec(id, name){
  if(!(await confirmBox('删掉 DNS 解析 ' + name + '？'))) return;
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/dns-delete', Object.assign({zone: cfmDNSZone, record_id: id}, cred));
  if(d.error) return toast(d.error, true);
  toast('DNS 解析已删除');
  cfmLoadDNSRecords();
}

// 每条 A/AAAA/CNAME 记录的小黄云开关：按原记录全量改，只翻 proxied。
async function cfmDNSToggleProxied(id){
  const rec = (cfmDNSRecords || []).find(r => r.id === id);
  if(!rec) return toast('找不到这条记录', true);
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await postJSON('/api/cf/manage/dns-update', Object.assign({
    zone: cfmDNSZone, record_id: id, record_type: rec.type,
    record_name: cfmDNSHostPart(rec.name), content: rec.content,
    ttl: rec.ttl || 1, proxied: !rec.proxied, priority: rec.priority || 0, data: rec.data || null,
  }, cred));
  if(d.error) return toast(d.error, true);
  toast(rec.proxied ? '小黄云已关闭' : '小黄云已开启');
  cfmLoadDNSRecords();
}

// ---- 回源管理页 ----
// v1.5.35：顶部按钮顺序改成 返回、刷新、新建回源规则；点“新建回源规则”弹
// #cfmornew 弹窗填表单（原来是页面内嵌的表单）。

function cfmORPageHTML(){
  return '<div class="cfsec-head"><h3>回源管理</h3><span class="cfhint">列表缓存 3 分钟</span></div>'
    + '<div class="cftoolbar"><button id="cfmORBack">‹ 返回</button><button id="cfmORRefresh">刷新</button><button class="primary" id="cfmORNew">新建回源规则</button></div>'
    + '<div class="dlist cf-list" id="cfmORAllList"><div class="hintline">加载中…</div></div>'
    + '<div id="cfmORFallback"></div>';
}

// v1.7.71：回源规则完整字段——表达式里的 http.host 条件解析与改写（域名输入框双向联动用）。
const CFM_OR_HOST_RE = /http\.host eq "([^"]+)"/;
let cfmORLinkBusy = false;
function cfmORExprDomain(expr){
  const m = String(expr || '').match(CFM_OR_HOST_RE);
  return m ? m[1] : '';
}
function cfmORExprWithDomain(expr, domain){
  const e = String(expr || '');
  if(CFM_OR_HOST_RE.test(e)) return e.replace(CFM_OR_HOST_RE, 'http.host eq "' + domain + '"');
  if(!e.trim()) return '(http.host eq "' + domain + '")';
  return e;
}
function cfmORSyncMatchMode(){
  const mode = ($('#cfmORMatchMode') && $('#cfmORMatchMode').value) || 'prefix';
  const pf = $('#cfmORPrefixField'); if(pf) pf.hidden = (mode === 'expr');
  const ef = $('#cfmORNewExprField'); if(ef) ef.hidden = (mode !== 'expr');
}
function cfmOROnDomainInput(){
  if(cfmORLinkBusy) return;
  const d = (($('#cfmOREDomain') && $('#cfmOREDomain').value) || '').trim().toLowerCase();
  const ex = $('#cfmOREExpr');
  if(!d || !ex) return;
  if(!cfmORExprDomain(ex.value) && ex.value.trim()) return; // 纯自定义表达式不硬塞 host 条件
  cfmORLinkBusy = true;
  ex.value = cfmORExprWithDomain(ex.value, d);
  cfmORLinkBusy = false;
}
function cfmOROnExprInput(){
  if(cfmORLinkBusy) return;
  const ex = $('#cfmOREExpr'); const dEl = $('#cfmOREDomain');
  if(!ex || !dEl) return;
  const host = cfmORExprDomain(ex.value);
  cfmORLinkBusy = true;
  if(host) dEl.value = host;
  cfmORLinkBusy = false;
}
// 读取 #cfmornew 共用的 4 个回源重写输入框 + 端口校验。
function cfmORReadActions(){
  const val = id => (($('#' + id) && $('#' + id).value) || '').trim();
  const hostHeader = val('cfmORHostHeader');
  const originHost = val('cfmOROriginHost');
  const sni = val('cfmORSNI');
  const portRaw = val('cfmORPort');
  const port = portRaw ? Number(portRaw) : 0;
  if(portRaw && (!Number.isInteger(port) || port < 1 || port > 65535)) return {error: '回源端口需为 1–65535'};
  if(!hostHeader && !originHost && !port && !sni) return {error: '至少填写一项回源重写（Host Header / 目标主机 / 回源端口 / SNI）'};
  return {hostHeader, originHost, port, sni};
}

function bindOriginPage(){
  const back = $('#cfmORBack');
  if(back) back.onclick = () => cfmShowPage('home');
  const ref = $('#cfmORRefresh');
  if(ref) ref.onclick = e => withBusy((e && e.currentTarget), () => cfmLoadOriginAll(true));
  const nw = $('#cfmORNew');
  if(nw) nw.onclick = () => cfmOpenORNew();
  const add = $('#cfmORAdd');
  if(add) add.onclick = async e => {
    const zone = ($('#cfmORZone') && $('#cfmORZone').value) || '';
    if(!zone) return toast('先选 Cloudflare 域名', true);
    const mode = ($('#cfmORMatchMode') && $('#cfmORMatchMode').value) || 'prefix';
    const prefix = (($('#cfmORPrefix') && $('#cfmORPrefix').value) || '').trim();
    const expr = (($('#cfmORNewExpr') && $('#cfmORNewExpr').value) || '').trim();
    if(mode === 'expr' ? !expr : !prefix) return toast(mode === 'expr' ? '匹配表达式不能为空' : '域名前缀不能为空', true);
    const act = cfmORReadActions();
    if(act.error) return toast(act.error, true);
    const cred = cfmCredBody();
    if(!cred) return;
    const body = {
      zone, description: (($('#cfmORDesc') && $('#cfmORDesc').value) || '').trim(),
      host_header: act.hostHeader, origin_host: act.originHost, port: act.port, sni: act.sni,
      ssl: ($('#cfmORSSL') && $('#cfmORSSL').value) || 'keep',
    };
    if(mode === 'expr') body.expression = expr; else body.prefix = prefix;
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/cf/manage/origin-add', Object.assign(body, cred)));
    if(d.error) return toast(d.error, true);
    toast('回源规则已新建：' + (d.domain || d.expression || ''));
    closeModal('cfmornew');
    cfmLoadORSSLNow();
    cfmLoadOriginAll();
  };
  const save = $('#cfmORSave');
  if(save) save.onclick = e => cfmSaveOriginRule(e && e.currentTarget);
  const del = $('#cfmORDelete');
  if(del) del.onclick = e => cfmDeleteOriginFromModal(e && e.currentTarget);
  const oz = $('#cfmORZone');
  if(oz) oz.onchange = cfmLoadORSSLNow;
  const mm = $('#cfmORMatchMode');
  if(mm) mm.onchange = cfmORSyncMatchMode;
  const ed = $('#cfmOREDomain');
  if(ed) ed.oninput = cfmOROnDomainInput;
  const ex = $('#cfmOREExpr');
  if(ex) ex.oninput = cfmOROnExprInput;
}

// 打开 #cfmornew 的新建模式。
function cfmOpenORNew(){
  cfmORMode = 'new';
  cfmOREditRule = null;
  const title = $('#cfmORTitle'); if(title) title.textContent = '新建回源规则';
  const nc = $('#cfmORNewCard'); if(nc) nc.hidden = false;
  const ec = $('#cfmOREditCard'); if(ec) ec.hidden = true;
  const sf = $('#cfmORSSLField'); if(sf) sf.hidden = false;
  const del = $('#cfmORDelete'); if(del) del.hidden = true;
  const add = $('#cfmORAdd'); if(add) add.hidden = false;
  const save = $('#cfmORSave'); if(save) save.hidden = true;
  const desc = $('#cfmORDesc'); if(desc) desc.value = '';
  const mm = $('#cfmORMatchMode'); if(mm) mm.value = 'prefix';
  cfmORSyncMatchMode();
  const prefix = $('#cfmORPrefix'); if(prefix) prefix.value = '';
  const nexpr = $('#cfmORNewExpr'); if(nexpr) nexpr.value = '';
  ['cfmORHostHeader', 'cfmOROriginHost', 'cfmORPort', 'cfmORSNI'].forEach(id => { const el = $('#' + id); if(el) el.value = ''; });
  const ssl = $('#cfmORSSL'); if(ssl) ssl.value = 'keep';
  cfmLoadORSSLNow();
  openModal('cfmornew');
}

// v1.7.70：点列表里的「管理」打开 #cfmornew 的管理模式，回显该条规则字段。
// v1.7.71：回显/可改完整字段（名称、表达式、Host Header、目标主机、回源端口、SNI、SSL、状态）。
function cfmOpenORManage(zone, index, domain, ruleId){
  const idx = Number(index);
  const r = (cfmORRules || []).find(x => (x.zone || '') === (zone || '') && Number(x.index) === idx
    && (!ruleId || String(x.id || '') === String(ruleId)));
  if(!r) return toast('规则已变化，请刷新', true);
  cfmORMode = 'edit';
  cfmOREditRule = Object.assign({}, r, {zone: r.zone || zone || '', index: idx});
  const title = $('#cfmORTitle'); if(title) title.textContent = '管理回源规则';
  const nc = $('#cfmORNewCard'); if(nc) nc.hidden = true;
  const ec = $('#cfmOREditCard'); if(ec) ec.hidden = false;
  const sf = $('#cfmORSSLField'); if(sf) sf.hidden = false;
  const del = $('#cfmORDelete'); if(del) del.hidden = false;
  const add = $('#cfmORAdd'); if(add) add.hidden = true;
  const save = $('#cfmORSave'); if(save) save.hidden = false;
  const descEl = $('#cfmORDesc'); if(descEl) descEl.value = r.description || '';
  const dEl = $('#cfmOREDomain'); if(dEl) dEl.value = r.domain || '';
  const zoneEl = $('#cfmOREZone'); if(zoneEl) zoneEl.textContent = r.zone || zone || '';
  const exprEl = $('#cfmOREExpr');
  if(exprEl) exprEl.value = r.expression || (r.domain ? '(http.host eq "' + r.domain + '")' : '');
  const enEl = $('#cfmOREEnabled'); if(enEl) enEl.value = (r.enabled === false ? '0' : '1');
  const hhEl = $('#cfmORHostHeader'); if(hhEl) hhEl.value = r.host_header || '';
  const ohEl = $('#cfmOROriginHost'); if(ohEl) ohEl.value = r.origin_host || '';
  const portEl = $('#cfmORPort'); if(portEl) portEl.value = (r.port ? String(r.port) : '');
  const sniEl = $('#cfmORSNI'); if(sniEl) sniEl.value = r.sni || '';
  const sslEl = $('#cfmORSSL'); if(sslEl) sslEl.value = 'keep';
  const sslNow = $('#cfmORSSLNow'); if(sslNow) sslNow.textContent = r.ssl ? '（当前：' + cfmSSLLabel(r.ssl) + '）' : '';
  openModal('cfmornew');
}

// 保存管理模式里改过的完整字段。
async function cfmSaveOriginRule(btn){
  if(cfmORMode !== 'edit' || !cfmOREditRule) return;
  const cur = cfmOREditRule;
  const act = cfmORReadActions();
  if(act.error) return toast(act.error, true);
  const enEl = $('#cfmOREEnabled');
  const enabled = !(enEl && String(enEl.value) === '0');
  const desc = (($('#cfmORDesc') && $('#cfmORDesc').value) || '').trim();
  const exprRaw = (($('#cfmOREExpr') && $('#cfmOREExpr').value) || '').trim();
  const domainIn = (($('#cfmOREDomain') && $('#cfmOREDomain').value) || '').trim().toLowerCase();
  let expr = exprRaw;
  let newDomain = domainIn;
  if(!expr) return toast('匹配表达式不能为空', true);
  // 只改了匹配域名（表达式未手动改）：同步改写表达式里的 http.host 条件。
  if(cur.domain && domainIn && domainIn !== String(cur.domain).toLowerCase() && expr === String(cur.expression || '')) {
    expr = cfmORExprWithDomain(cur.expression || '', domainIn);
  } else if(expr !== String(cur.expression || '')) {
    const host = cfmORExprDomain(expr);
    if(host) newDomain = host;
  }
  const cred = cfmCredBody();
  if(!cred) return;
  const d = await withBusy(btn, () => postJSON('/api/cf/manage/origin-update', Object.assign({
    zone: cur.zone, index: Number(cur.index), domain: cur.domain || '', rule_id: cur.id || '',
    new_domain: newDomain, expression: expr, description: desc,
    host_header: act.hostHeader, origin_host: act.originHost, port: act.port, sni: act.sni,
    enabled: enabled, ssl: ($('#cfmORSSL') && $('#cfmORSSL').value) || 'keep',
  }, cred)));
  if(d.error) return toast(d.error, true);
  toast('回源规则已保存' + (newDomain ? '：' + newDomain : ''));
  closeModal('cfmornew');
  if(cfmORReloadFn) cfmORReloadFn(); else cfmLoadOriginAll();
}

// 管理模式底栏的「删除规则」：确认后删当前规则，关弹窗并刷新列表。
function cfmDeleteOriginFromModal(btn){
  return withBusy(btn, async () => {
    if(cfmORMode !== 'edit' || !cfmOREditRule) return;
    const cur = cfmOREditRule;
    await cfmDeleteOriginRule(cur.zone, cur.index, cur.domain, () => {
      closeModal('cfmornew');
      if(cfmORReloadFn) cfmORReloadFn(); else cfmLoadOriginAll();
    }, cur.id);
  });
}

// 回源管理点进来直接列出当前凭证下所有域名的规则（逐个 zone 汇总），
// 每条标明所属域名与该域名的 SSL 模式。
async function cfmLoadOriginAll(refresh){
  const body = cfmCredBody();
  if(!body) return;
  if(refresh) body.refresh = true; // 点刷新强制重查，绕过后端短时缓存
  const list = $('#cfmORAllList');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const fb = $('#cfmORFallback');
  if(fb) fb.innerHTML = '';
  const d = await cfmPost('/api/cf/manage/origin-list-all', body);
  if(!d) return;
  if(d.error){
    // zones 取不到时回退到按域名单独查，页面不空掉。
    if(list) list.innerHTML = '<div class="errline">汇总失败：' + esc(d.error) + '（可按域名单独查）</div>';
    if(fb){
      fb.innerHTML = cfmORFallbackHTML();
      const b = $('#cfmORFBLoad');
      if(b) b.onclick = cfmLoadOriginListFB;
    }
    return;
  }
  if(!list) return;
  const rules = d.rules || [];
  const zoneErrs = d.zone_errors || [];
  cfmORRules = rules;
  cfmORReloadFn = () => cfmLoadOriginAll();
  if(!rules.length && !zoneErrs.length){ list.innerHTML = '<div class="hintline">当前凭证下还没有回源规则。</div>'; return; }
  list.innerHTML = rules.map(r => cfmOriginRowHTML(r)).join('')
    + zoneErrs.map(z => '<div class="errline">' + esc(z.zone || '') + ' 查询失败：' + esc(z.error || '') + '</div>').join('');
  bindOriginRowButtons(list);
}

function bindOriginRowButtons(list){
  if(!list || !list.querySelectorAll) return;
  list.querySelectorAll('[data-cfmormng]').forEach(b => {
    b.onclick = () => cfmOpenORManage(b.dataset.cfmorzone, b.dataset.cfmoridx, b.dataset.cfmordomain, b.dataset.cfmorid);
  });
}

function cfmOriginRowHTML(r){
  const desc = r.description || r.domain || '未命名规则';
  const ssl = r.ssl ? cfmSSLLabel(r.ssl) : '';
  // v1.7.71：卡片压缩——「管理」按钮放进标题同行右侧，下方只留一行紧凑徽章信息
  // （所属域名 / 端口 / SSL / 有设置的 Host Header、目标主机、SNI）。
  const bits = '<span class="badge">所属域名 ' + esc(r.zone || '') + '</span>'
    + (r.port > 0 ? '<span class="badge acc">端口 ' + esc(String(r.port)) + '</span>' : '')
    + (ssl ? '<span class="badge ok">SSL ' + esc(ssl) + '</span>' : '')
    + (r.host_header ? '<span class="badge">Host ' + esc(r.host_header) + '</span>' : '')
    + (r.origin_host ? '<span class="badge">目标主机 ' + esc(r.origin_host) + '</span>' : '')
    + (r.sni ? '<span class="badge">SNI ' + esc(r.sni) + '</span>' : '');
  return '<div class="cfitem cfitem-or' + (r.enabled === false ? ' off' : '') + '"><div class="cfitem-head">'
    + '<div class="cfitem-title grow">' + esc(desc) + '</div>'
    + (r.enabled === false ? tag('', '（已停用）') : '')
    + '<button class="cfmormng" data-cfmormng="1" data-cfmorzone="' + esc(r.zone || '') + '" data-cfmoridx="' + esc(String(r.index == null ? '' : r.index)) + '" data-cfmordomain="' + esc(r.domain || '') + '" data-cfmorid="' + esc(r.id || '') + '">管理</button>'
    + '</div>'
    + '<div class="cfbadges cfm-orinfo">' + bits + '</div></div>';
}

async function cfmDeleteOriginRule(zone, index, domain, reload, ruleId){
  if(!(await confirmBox('删掉回源规则 ' + (domain || '') + '？会同时删掉该域名的 DNS 解析。'))) return;
  const cred = cfmCredBody();
  if(!cred) return;
  const dd = await postJSON('/api/cf/manage/origin-delete', Object.assign({zone, index: Number(index), domain: domain || '', rule_id: ruleId || ''}, cred));
  if(dd.error){ toast(dd.error, true); if(reload) reload(); return; }
  toast('回源规则已删除' + (dd.domain ? '：' + dd.domain : ''));
  if(reload) reload();
}

// 汇总失败时的回退：手动填域名，单独拉该域名的规则。
function cfmORFallbackHTML(){
  return '<div class="cfcard"><h3>按域名查回源规则</h3>'
    + '<label class="field"><span>域名（手动输入）</span><input id="cfmORFBZone" type="text" placeholder="example.com" autocapitalize="off" spellcheck="false"></label>'
    + '<div class="cftoolbar"><button class="primary" id="cfmORFBLoad">拉取规则</button></div>'
    + '<div class="dlist cf-list" id="cfmORDelList"><div class="hintline">填域名后点「拉取规则」</div></div></div>';
}

async function cfmLoadOriginListFB(){
  const body = cfmCredBody();
  if(!body) return;
  const zoneEl = $('#cfmORFBZone');
  const zone = zoneEl ? zoneEl.value.trim() : '';
  if(!zone) return toast('先填域名', true);
  const list = $('#cfmORDelList');
  if(list) list.innerHTML = '<div class="hintline">加载中…</div>';
  const d = await cfmPost('/api/cf/manage/origin-list', Object.assign({zone}, body));
  if(!d) return;
  if(d.error){ if(list) list.innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  if(!list) return;
  const rules = (d.rules || []).map(r => Object.assign({}, r, {zone}));
  cfmORRules = rules;
  cfmORReloadFn = () => cfmLoadOriginListFB();
  if(!rules.length){ list.innerHTML = '<div class="hintline">该域名没有回源规则。</div>'; return; }
  list.innerHTML = rules.map(r => cfmOriginRowHTML(r)).join('');
  bindOriginRowButtons(list);
}

// 读一个 Zone 的当前 SSL 模式，只填新建回源规则那栏的“当前：…”提示。
async function cfmLoadORSSLNow(){
  const zone = $('#cfmORZone') && $('#cfmORZone').value;
  const label = $('#cfmORSSLNow');
  if(!label) return;
  if(!zone){ label.textContent = ''; return; }
  const body = cfmCredBody();
  if(!body) return;
  const d = await cfmPost('/api/cf/manage/origin-list', Object.assign({zone}, body));
  if(d && !d.error && d.ssl) label.textContent = '（当前：' + cfmSSLLabel(d.ssl) + '）';
}


// ---- 节点证书选择 ----

// 三组固定标题（自签 / 域名 / IP）：某组没证书显示“暂无”，不可用组整体置灰并显示原因。
function nodeCertBoxHTML(opts){
  if(!opts || opts.error) return '<div class="hintline">' + esc((opts && opts.error) || '读不到可选证书') + '</div>';
  if(opts.eligible === false) return '<div class="hintline">' + esc(opts.reason || '这个入站不能绑证书') + '</div>';
  const cur = opts.current || null;
  const titles = {self: '自签证书', domain: '域名证书', ip: 'IP 证书'};
  // 不可用的组直接不显示（不置灰、不列原因）。
  const groups = (opts.types || []).filter(t => t.available).map(t => {
    const title = titles[t.type] || t.type;
    let inner = '';
    if(!(t.certs || []).length){
      inner = '<div class="hintline">暂无</div>';
    } else {
      inner = (t.certs || []).map(c => {
        const label = c.label || c.domain;
        // 自签组：共享证书那项的值是 "self"，当前域名是 "自签证书"；
        // 指定域名的自签证书按域名对。其他组按域名对。
        const checked = cur && (t.type === 'self'
          ? (cur.kind === 'self' && (c.domain === 'self' ? cur.domain === '自签证书' : cur.domain === c.domain))
          : (t.type !== 'self' && cur.domain === c.domain));
        return '<label class="chk" style="margin-bottom:8px"><input type="radio" name="ncCert" value="' + esc(c.domain) + '"' + (checked ? ' checked' : '') + '> ' + esc(label) + ' <span class="dim">剩 ' + c.days + ' 天</span></label>';
      }).join('');
    }
    return '<div class="sec"><h3>' + title + '</h3>' + inner + '</div>';
  }).join('');
  return groups || '<div class="hintline">暂无可选证书</div>';
}

async function openNodeCertBox(file){
  nodeCertFile = file;
  $('#nctitle').textContent = '选择证书 · ' + (nodeCur && nodeCur.tag || file);
  $('#ncbody').innerHTML = '<div class="hintline">正在读取可选证书…</div>';
  openModal('nodecert');
  try{
    const opts = await api('/api/nodes/cert-options?file=' + encodeURIComponent(file));
    nodeCertOpts = opts;
    $('#ncbody').innerHTML = nodeCertBoxHTML(opts);
  }catch(e){
    $('#ncbody').innerHTML = '<div class="hintline">读取失败：' + esc(e.message || e) + '</div>';
  }
}

async function submitNodeCertBind(){
  const sel = document.querySelector('#ncbody input[name="ncCert"]:checked');
  if(!sel) return toast('先选一个证书', true);
  const d = await withBusy($('#ncGoBind'), () =>
    postJSON('/api/nodes/cert', {file: nodeCertFile, action: 'bind', domain: sel.value}));
  if(d.error) return toast(d.error, true);
  closeModal('nodecert');
  toast('证书已绑定');
  openNodeSheet(nodeCertFile); loadNodes(true);
}

// ---- 添加入站（三项组合：协议 × 传输 × 安全）----

function comboList(){
  const c = nodesState.combos || {};
  return c.combos || [];
}
function comboTransports(proto){
  const order = (nodesState.combos && nodesState.combos.transport_order) || [];
  const seen = [];
  comboList().forEach(c => { if(c.protocol === proto && !seen.includes(c.transport)) seen.push(c.transport); });
  return order.filter(t => seen.includes(t)).concat(seen.filter(t => !order.includes(t)));
}
function comboSecurities(proto, transport){
  const seen = [];
  comboList().forEach(c => { if(c.protocol === proto && c.transport === transport && !seen.includes(c.security)) seen.push(c.security); });
  return seen;
}
function comboFind(proto, transport, security){
  return comboList().find(c => c.protocol === proto && c.transport === transport && c.security === security) || null;
}
function comboSecurityTitle(proto){
  if(proto === 'shadowsocks') return '加密方法';
  if(proto === 'shadowtls') return '版本';
  if(proto === 'snell') return '模式';
  return '安全';
}
function comboSecurityLabel(sec){
  const labels = (nodesState.combos && nodesState.combos.security_labels) || {};
  return labels[sec] || sec;
}
function comboTransportLabel(t){
  const labels = (nodesState.combos && nodesState.combos.transport_labels) || {};
  return labels[t] || t;
}

async function openNodeCreate(){
  // 入站列表、证书域名、伪装站都是当前 VPS 的：刚切过来还没读回就先读一份，
  // 不然建入站时证书下拉和 Reality 伪装域名都是上一台 VPS 的。
  if(srvData.nodes !== srvCur || nodesState.err) await loadNodes(true);
  if(srvData.selfsteal !== srvCur) await loadSelfSteal(true);
  // 读不到这台 VPS 的入站就不开一个空弹窗（协议下拉是后端给的，没数据就是空壳）
  if(nodesState.err) return toast('这台 VPS 的入站读不到，稍后再试：' + nodesState.err, true);
  const protos = (nodesState.combos && nodesState.combos.protocols) || [];
  $('#ncProto').innerHTML = protos.map(p => '<option value="' + esc(p.id) + '">' + esc(p.label) + '</option>').join('');
  $('#ncSNI').innerHTML = (nodesState.reality_sites || []).map(s => '<option>' + esc(s) + '</option>').join('');
  $('#ncSNI').value = (nodesState.reality_sites || []).slice(-1)[0] || 'www.iij.ad.jp';
  $('#ncSNICustom').value = '';
  $('#ncHandshake').value = '';
  $('#ncPort').value = '';
  $('#ncHop').checked = false; $('#ncHopRange').hidden = true;
  $('#ncHopMin').value = ''; $('#ncHopMax').value = ''; $('#ncObfs').value = '';
  if($('#ncPktBox')) $('#ncPktBox').hidden = true;
  $('#ncPktServerMin').value = '512'; $('#ncPktServerMax').value = '1200';
  $('#ncPktClientMin').value = '512'; $('#ncPktClientMax').value = '1200';
  $('#ncMasqBox').innerHTML = masqFormHTML('nc', null); masqBind('nc');
  $('#ncBBRProfile').value = 'standard';
  $('#ncUpMbps').value = ''; $('#ncDownMbps').value = ''; $('#ncIgnoreClientBW').checked = false;
  $('#ncCongestion').value = 'bbr'; $('#ncFlow').value = ''; ncFlowCombo = '';
  $('#ncFallbackServer').value = ''; $('#ncFallbackPort').value = '';
  $('#ncMTU').value = '';
  // v1.7.63：新增字段重置
  if($('#ncRemark')) $('#ncRemark').value = '';
  if($('#ncListen')) $('#ncListen').value = '::';
  if($('#ncExternalHost')) $('#ncExternalHost').value = '';
  if($('#ncExternalPort')) $('#ncExternalPort').value = '';
  if($('#ncPath')) $('#ncPath').value = '';
  if($('#ncHost')) $('#ncHost').value = '';
  if($('#ncXHTTPMode')) $('#ncXHTTPMode').value = '';
  if($('#ncServiceName')) $('#ncServiceName').value = '';
  if($('#ncTFO')) $('#ncTFO').checked = false;
  if($('#ncALPN')) $('#ncALPN').value = '';
  if($('#ncTLSMin')) $('#ncTLSMin').value = '';
  if($('#ncTLSMax')) $('#ncTLSMax').value = '';
  if($('#ncDisableSNI')) $('#ncDisableSNI').checked = false;
  if($('#ncAllowInsecure')) $('#ncAllowInsecure').checked = false;
  if($('#ncECH')) $('#ncECH').checked = false;
  if($('#ncECHHint')) $('#ncECHHint').hidden = true;
  if($('#ncRealityFP')) $('#ncRealityFP').value = 'firefox';
  if($('#ncRealityPriv')) $('#ncRealityPriv').value = '';
  if($('#ncRealityPub')) $('#ncRealityPub').value = '';
  if($('#ncRealityShortIDs')) $('#ncRealityShortIDs').value = '';
  if($('#ncRealityMaxDiff')) $('#ncRealityMaxDiff').value = '';
  if($('#ncSniff')) $('#ncSniff').checked = false;
  if($('#ncTrafficGB')) $('#ncTrafficGB').value = '';
  if($('#ncExpireDays')) $('#ncExpireDays').value = '';
  if($('#ncDetailMore')) $('#ncDetailMore').open = false;
  if($('#ncDetailAdv')) $('#ncDetailAdv').open = false;
  renderNcListenQuick();
  fillBoundOutboundSelect();
  $('#ncSelfSteal').checked = false; syncNcSelfSteal();
  fillCertSelect('#ncDomain');
  fillCertSelect('#ncSSDomain');
  if($('#ncSelfDomain')) $('#ncSelfDomain').value = 'www.bing.com';
  if(ssState && ssState.enabled){
    if(ssState.domain) $('#ncSSDomain').value = ssState.domain;
    if(ssState.service) $('#ncSSService').value = ssState.service;
  }
  ncCertKindShown = ''; // 证书下拉按当前组合重建（自签类入站第一项是自签证书）
  updateComboProto();
  ncSrvRender();
  openModal('nodecreate');
}

// 选了协议：重建传输选项（只列合法的），再重建安全选项；切换时清掉旧传输参数。
function updateComboProto(){
  const proto = $('#ncProto').value;
  const transports = comboTransports(proto);
  $('#ncTransport').innerHTML = transports.map(t => '<option value="' + esc(t) + '">' + esc(comboTransportLabel(t)) + '</option>').join('');
  // 原生传输的协议没有传输选择：整个传输部分隐藏。
  $('#ncTransportSec').hidden = transports.length === 1 && transports[0] === 'native';
  $('#ncSecurityTitle').textContent = comboSecurityTitle(proto);
  $('#ncSecurityLabel').textContent = comboSecurityTitle(proto);
  // v1.5.19：只有 VLESS 协议下面才有“开启 VLESS 加密”复选框。
  $('#ncEncWrap').hidden = proto !== 'vless';
  $('#ncHy2Wrap').hidden = proto !== 'hysteria2';
  $('#ncTuicWrap').hidden = proto !== 'tuic';
  $('#ncFallbackWrap').hidden = proto !== 'trojan';
  $('#ncWGWrap').hidden = proto !== 'wireguard';
  updateComboTransport();
}

// 选了传输：重建安全选项（只列合法的）。
function updateComboTransport(){
  const proto = $('#ncProto').value;
  const transport = $('#ncTransport').value;
  const secs = comboSecurities(proto, transport);
  $('#ncSecurity').innerHTML = secs.map(s => '<option value="' + esc(s) + '">' + esc(comboSecurityLabel(s)) + '</option>').join('');
  updateComboFields();
}

// 按当前组合显示/隐藏条件字段：Reality 伪装域名、证书域名、自签证书提示、握手域名。
var ncCertKindShown = '';
function updateComboFields(){
  const c = comboFind($('#ncProto').value, $('#ncTransport').value, $('#ncSecurity').value) || {};
  $('#ncSNIWrap').hidden = !c.needs_sni;
  $('#ncHSWrap').hidden = !c.needs_hs;
  $('#ncTLSWrap').hidden = !(c.cert === 'domain' || c.cert === 'self');
  // v1.5.18：自签类入站（hy2/tuic/anytls）创建时也能选域名/IP 证书：
  // 证书下拉第一项是自签证书（自动生成），后面是已有的域名/IP 证书。
  // 证书种类变了才重建下拉，免得切传输时把用户刚选的证书重置掉。
  const certKind = c.cert || 'none';
  if(certKind !== ncCertKindShown){
    ncCertKindShown = certKind;
    fillCertSelect('#ncDomain', certKind === 'self');
  }
  $('#ncDomainWrap').hidden = !(certKind === 'domain' || certKind === 'self');
  $('#ncDomainLabel').textContent = certKind === 'self' ? '证书' : '证书域名';
  syncNcFlow();
  syncNcDetails();
  syncNcSelfDomain();
}

// v1.7.63：按当前协议/传输/安全显示传输细项、TLS 细项、Reality 细项。
function syncNcDetails(){
  const proto = $('#ncProto').value;
  const tr = $('#ncTransport').value;
  const sec = $('#ncSecurity').value;
  const c = comboFind(proto, tr, sec) || {};
  const supPath = ['ws', 'http', 'httpupgrade', 'xhttp', 'xhttp-udp'].includes(tr);
  const isXHTTP = ['xhttp', 'xhttp-udp'].includes(tr);
  const isGrpc = tr === 'grpc';
  if($('#ncPathWrap')) $('#ncPathWrap').hidden = !supPath;
  if($('#ncHostWrap')) $('#ncHostWrap').hidden = !supPath;
  if($('#ncXHTTPModeWrap')) $('#ncXHTTPModeWrap').hidden = !isXHTTP;
  if($('#ncServiceNameWrap')) $('#ncServiceNameWrap').hidden = !isGrpc;
  // tcp_fast_open 只对走 TCP 的入站有意义（原生 UDP 协议 / QUIC / xhttp-udp 不显示）
  if($('#ncTFOWrap')) $('#ncTFOWrap').hidden = ['wireguard', 'hysteria2', 'tuic'].includes(proto) || tr === 'quic' || tr === 'xhttp-udp';
  if($('#ncListenWrap')) $('#ncListenWrap').hidden = proto === 'wireguard';
  // naive / http 代理 / mixed 的 TLS 细项写不进它们自己的链接格式，界面不给改，
  // 免得服务端改了 ALPN / 开了 ECH 而客户端链接里带不过去。
  const tlsFixed = ['hysteria2', 'tuic'].includes(proto) || tr === 'quic' || tr === 'xhttp-udp' ||
    ['naive', 'http', 'mixed'].includes(proto);
  const tlsVisible = $('#ncTLSWrap') && !$('#ncTLSWrap').hidden;
  if($('#ncTLSOptions')) $('#ncTLSOptions').hidden = !(sec === 'tls' && tlsVisible && !tlsFixed);
  if($('#ncRealityOptions')) $('#ncRealityOptions').hidden = !(sec === 'reality' && !!c.needs_sni);
  // WireGuard 没有用户名身份，限额与到期对它无效
  if($('#ncQuotaGrid')) $('#ncQuotaGrid').hidden = proto === 'wireguard';
  // Snell / Shadowsocks 单用户方法没有 users[]，按流量上限无法统计，只留到期天数
  const ncSingleQuota = proto === 'snell' || (proto === 'shadowsocks' && ['none', '2022-blake3-chacha20-poly1305'].includes(sec));
  if($('#ncTrafficWrap')) {
    $('#ncTrafficWrap').hidden = ncSingleQuota;
    if(ncSingleQuota && $('#ncTrafficGB')) $('#ncTrafficGB').value = '';
  }
  const anyTr = !$('#ncPathWrap').hidden || !$('#ncHostWrap').hidden || !$('#ncXHTTPModeWrap').hidden ||
    !$('#ncServiceNameWrap').hidden || !$('#ncTFOWrap').hidden;
  if($('#ncTransportDetail')) $('#ncTransportDetail').hidden = !anyTr;
  // 展开后一个子区块都没有（hy2 / tuic / ss / snell / shadowtls / wireguard）就整张卡片藏掉，
  // 免得点「展开」只开出一个空盒子；第一个可见子区块去掉上虚线，不重复分隔。
  let firstVisible = true;
  ['#ncTransportDetail', '#ncTLSOptions', '#ncRealityOptions'].forEach(id => {
    const el = $(id);
    if(!el) return;
    el.classList.toggle('ncf', !el.hidden && firstVisible);
    if(!el.hidden) firstVisible = false;
  });
  if($('#ncDetailMore')){
    $('#ncDetailMore').hidden = firstVisible;
    if(firstVisible) $('#ncDetailMore').open = false;
  }
  if($('#ncECHHint')) $('#ncECHHint').hidden = !($('#ncECH') && $('#ncECH').checked);
}

// v1.7.64：监听地址快捷填充按钮（手机端 datalist 小箭头点不动，改成点一下直接填）。
function renderNcListenQuick(){
  const box = $('#ncListenQuick');
  if(!box) return;
  const vals = ['::', '0.0.0.0', '127.0.0.1'];
  if(nodesState.public_ip && !vals.includes(nodesState.public_ip)) vals.push(nodesState.public_ip);
  box.innerHTML = vals.map(v => '<button type="button" data-nclisten="' + esc(v) + '">' + esc(v) + '</button>').join('');
  box.onclick = e => {
    const t = e && e.target;
    const b = t && t.closest ? t.closest('[data-nclisten]') : null;
    if(!b) return;
    const inp = $('#ncListen');
    if(inp) inp.value = b.dataset.nclisten;
  };
}

function fillBoundOutboundSelect(){
  const el = $('#ncBoundOutbound');
  if(!el) return;
  const list = nodesState.outbound_options || [];
  el.innerHTML = '<option value="">不绑定（走默认 / 现有分流）</option>' + list.map(o => {
    const label = (o.type === 'exit' ? '' : (o.type === 'direct' ? '直连 · ' : '出站 · ')) + o.tag + (o.note ? '（' + o.note + '）' : '');
    return '<option value="' + esc(o.tag) + '">' + esc(label) + '</option>';
  }).join('');
  el.value = '';
}

// 自签证书域名输入对应的指纹：填的域名已有自签证书就直接展示指纹，
// 新域名还没生成就提示创建时自动生成；输入留空回退共享自签证书。
function ncSelectedSelfCert(){
  if((($('#ncDomain') && $('#ncDomain').value) || '') !== '') return null;
  const dom = (($('#ncSelfDomain') && $('#ncSelfDomain').value) || '').trim();
  if(!dom) return nodesState.self_shared || null;
  return (nodesState.self_certs || []).find(c => c && c.domain === dom) || null;
}
// 自签证书有 SHA-256 指纹（或创建时自动生成带指纹的自签证书）时，
// 链接用 pinSHA256 校验，不能开启 allow_insecure。
function ncSelfCertPinned(){
  if(ncCertKindShown !== 'self') return false;
  const domSel = $('#ncDomain');
  if(!domSel || (domSel.value || '') !== '') return false; // 选了域名/IP 证书
  const cert = ncSelectedSelfCert();
  if(!cert) return true; // 新自签域名：创建时自动生成 10 年自签证书并写入指纹
  return !!certFpFields(cert);
}
function syncNcAllowInsecure(){
  const box = $('#ncAllowInsecure');
  if(!box) return;
  const pinned = ncSelfCertPinned();
  if(pinned) box.checked = false;
  box.disabled = pinned;
  const hint = $('#ncAllowInsecureHint');
  if(hint) hint.hidden = !pinned;
}
function renderNcCertFp(){
  const box = $('#ncCertFp');
  if(!box) return;
  if(ncCertKindShown !== 'self' || $('#ncTLSWrap') && $('#ncTLSWrap').hidden){ box.hidden = true; box.innerHTML = ''; return; }
  if((($('#ncDomain') && $('#ncDomain').value) || '') !== ''){ box.hidden = true; box.innerHTML = ''; return; }
  const cert = ncSelectedSelfCert();
  if(cert && certFpFields(cert)){
    box.innerHTML = certFpHtml(cert, '自签证书指纹') + '<div class="fphint" style="margin-top:6px">客户端验证：pinSHA256 / Clash fingerprint / sing-box certificate_public_key_sha256 都可直接复制。</div>';
    box.hidden = false;
    return;
  }
  box.innerHTML = certFpHintHtml('新域名尚未生成自签证书：创建时自动生成 10 年自签证书并写入链接指纹。');
  box.hidden = false;
}

// v1.7.27：VLESS 流控对纯 TCP + TLS / Reality（正规证书与自签证书都支持）且没开 VLESS 加密时显示
// （Vision 跑不了传输层、无 TLS、加密连接）。组合一变就回到该组合的默认：
// Reality 默认 vision（同脚本模板），TLS 默认无。
// v1.7.28：本机内核支持 Vision + VLESS 加密（/api/nodes 的 vision_enc）时，开加密也显示，
// 加密时默认无（Vision + 加密要显式选，同后端默认）。
var ncFlowCombo = '';
function ncEncOn(){ return !!($('#ncEnc') && $('#ncEnc').checked); }
function ncFlowOK(){
  return $('#ncProto').value === 'vless' && $('#ncTransport').value === 'tcp'
    && ['tls', 'reality'].includes($('#ncSecurity').value) && (!ncEncOn() || !!nodesState.vision_enc);
}
function syncNcFlow(){
  const ok = ncFlowOK();
  $('#ncFlowWrap').hidden = !ok;
  const combo = ok ? $('#ncSecurity').value + (ncEncOn() ? '+enc' : '') : '';
  if(combo !== ncFlowCombo){
    ncFlowCombo = combo;
    $('#ncFlow').value = combo === 'reality' ? 'xtls-rprx-vision' : '';
  }
}
// 只传与默认不同的值：Reality 选无传 none、TLS 选 vision 传 vision，
// 默认值不传，老版本被控照旧能建；加密时默认就是无，只在选了 vision 时传。
function ncFlowBody(body){
  if(!ncFlowOK()) return;
  const v = $('#ncFlow').value, sec = $('#ncSecurity').value;
  if(ncEncOn()){
    if(v) body.flow = v;
    return;
  }
  if(sec === 'reality' && !v) body.flow = 'none';
  if(sec === 'tls' && v) body.flow = v;
}

// v1.5.19：自签证书域名输入框——只在自签类入站（hy2/tuic/anytls）
// 选了“自签证书（自动生成）”时出现，默认 www.bing.com，用户可以改成
// 自己的域名；该域名已有自签证书就复用，没有就新生成一张。
// 选了域名/IP 证书时不显示（走证书下拉）。
function syncNcSelfDomain(){
  const wrap = $('#ncSelfDomainWrap');
  if(!wrap) return;
  const self = ncCertKindShown === 'self' && $('#ncDomain') && $('#ncDomain').value === '';
  wrap.hidden = !self;
  if(self){
    const inp = $('#ncSelfDomain');
    if(inp && !inp.value.trim()) inp.value = 'www.bing.com';
  }
  renderNcCertFp();
  syncNcAllowInsecure();
}

// Reality 密钥对：重新生成一对；手填私钥后自动推算公钥。
// 密钥对生成是纯本地算法，固定发给主面板本机（不带 X-Fanout-Server）：
// 老子机的 /api 还没有这个端点，且给哪台 VPS 建节点都用同一套算法。
// 私钥走 POST 请求体，不进 URL（nginx access log 会记完整请求行）。
async function regenerateNcRealityKeypair(){
  try{
    const d = await postJSON('/api/nodes/reality-keypair', {}, 'local');
    if(!d || d.error) return toast((d && d.error) || '生成失败', true);
    if($('#ncRealityPriv')) $('#ncRealityPriv').value = d.private_key || '';
    if($('#ncRealityPub')) $('#ncRealityPub').value = d.public_key || '';
    toast('已生成新的 Reality 密钥对');
  }catch(e){ toast('生成失败：' + String((e && e.message) || e), true); }
}
async function deriveNcRealityPub(){
  const priv = ($('#ncRealityPriv') && $('#ncRealityPriv').value.trim()) || '';
  if(!priv){ if($('#ncRealityPub')) $('#ncRealityPub').value = ''; return; }
  try{
    const d = await postJSON('/api/nodes/reality-keypair', {private_key: priv}, 'local');
    if($('#ncRealityPub')) $('#ncRealityPub').value = (!d || d.error) ? '' : (d.public_key || '');
  }catch(e){ if($('#ncRealityPub')) $('#ncRealityPub').value = ''; }
}

// 偷自己勾上时 Reality 伪装域名 / 自定义域名两项隐藏且不提交（SNI 用自己域名）。
function ncSelfStealOn(){
  return $('#ncSecurity').value === 'reality' && !!($('#ncSelfSteal') && $('#ncSelfSteal').checked)
    && !$('#ncSNIWrap').hidden;
}
function syncNcSelfSteal(){
  const on = !!($('#ncSelfSteal') && $('#ncSelfSteal').checked);
  $('#ncSelfStealWrap').hidden = !on;
  $('#ncSNIFields').hidden = on;
}

function fillCertSelect(sel, includeSelf){
  const el = $(sel);
  if(!el) return;
  const list = nodesState.cert_domains || [];
  let html = '';
  // v1.7.64：自签证书只留这一项，具体域名在下面的「自签证书域名」里填。
  if(includeSelf) html += '<option value="">自签证书（自动生成）</option>';
  html += list.length
    ? list.map(d => '<option>' + esc(d) + '</option>').join('')
    : '<option value="">（还没有域名证书，先去「Nginx与证书」申请）</option>';
  el.innerHTML = html;
}

async function openSubAdd(){
  if(srvCur !== 'local' || subsState.can_add_user === false) return toast('子机不能添加用户，请到主面板添加', true);
  // 有子机且在本机：按 VPS 分组选入站（xusers.js）
  if(typeof xMulti === 'function' && xMulti()) return xOpenForm('');
  // 刚切过来还没读回新 VPS 的入站 / 订阅状态：先读新 VPS 的。
  // 以前直接用上回的 nodesState，表单列的是上一台 VPS 的入站，要刷新整页才对。
  if(srvData.nodes !== srvCur || nodesState.err) await loadNodes(true);
  if(srvData.subs !== srvCur || subsState.err) await loadSubs(true);
  // 入站都没读到就别弹一个「还没有入站」的空表单
  if(nodesState.err) return toast('这台 VPS 的入站读不到，稍后再试：' + nodesState.err, true);
  if(typeof xForm !== 'undefined') xForm = {on: false, edit: ''};
  $('#saTitle').textContent = '添加用户';
  $('#saName').disabled = false;
  $('#saUUIDRow').hidden = false;
  $('#saName').value = '';
  $('#saUUID').value = '';
  const nodes = (nodesState.nodes || []);
  // v1.5.23：Snell 只有一个共享密钥、加不了用户，默认不勾选且禁用
  //（后端 dry-run 也会整体拒绝，但前端先拦住，免得用户白填一通）。
  // v1.7.11：SS none / 2022-chacha 同为单用户方法，一样禁用。
  const noAddUser = n => n.kind === 'snell' ||
    (n.kind === 'shadowsocks' && ['none', '2022-blake3-chacha20-poly1305'].includes(n.method));
  $('#saFiles').innerHTML = nodes.length
    ? nodes.map(n => noAddUser(n)
      ? '<label class="dim"><input type="checkbox" value="' + esc(n.file) + '" disabled> '
        + esc(n.tag) + ' <span class="dim">:' + n.port + '（' + (n.kind === 'snell' ? 'Snell' : 'Shadowsocks ' + esc(n.method)) + ' 不支持加用户）</span></label>'
      : '<label><input type="checkbox" value="' + esc(n.file) + '" checked> '
        + esc(n.tag) + ' <span class="dim">:' + n.port
        + (n.kind === 'wireguard' ? '（WireGuard，独立密钥；限速/流量不支持）' : '') + '</span></label>').join('')
    : '<div class="hintline">还没有入站，先添加一个</div>';
  const go = $('#saGo'); go.disabled = false; go.textContent = '创建';
  $('#saSite').hidden = true;
  openModal('subadd');
  if(subsState.sub_ready === false) await openSubAddSite();
}

// 还没有订阅主站：表单里多出订阅域名 / 前缀 / 端口
async function openSubAddSite(){
  {
    let certs = infraState.certs || [];
    if(!certs.length){ try{ const c = await api('/api/certs'); certs = infraState.certs = c.certs || []; }catch(e){} }
    const wild = c => c.domain.startsWith('*.') || (c.dns_names || []).includes('*.' + c.domain);
    const names = [];
    certs.forEach(c => { if(c.domain && !c.self_signed && !names.some(x => x.domain === c.domain)) names.push(c); });
    $('#saCert').innerHTML = names.length
      ? names.map(c => '<option value="' + esc(c.domain) + '" data-wild="' + (wild(c) ? 1 : 0) + '">' + esc(c.domain) + '</option>').join('')
      : '<option value="">（没有证书，先申请）</option>';
    $('#saCert').onchange = () => {
      const o = $('#saCert').selectedOptions[0];
      $('#saPrefixRow').hidden = !(o && o.dataset.wild === '1');
    };
    $('#saCert').onchange();
    $('#saPrefix').value = '';
    $('#saPort').value = '443';
    $('#saSite').hidden = false;
  }
}

// ================= 用户管理 =================

var subsState = {subs: [], nodes: []};

async function loadSubs(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/subs');
    if(srvStale(gen)) return;
    if(d.error){ subsFailed(d.error, quiet); return; }
    subsState = d;
    srvData.subs = srvCur;
    if(typeof loadXUsers === 'function') await loadXUsers();
    if(srvStale(gen)) return;
    renderSubs();
  }catch(e){ subsFailed(String((e && e.message) || e), quiet); }
}

// 读用户失败：手上没有当前 VPS 的用户时，把原因写在列表位置。
function subsFailed(msg, quiet){
  if(!quiet) toast(msg || '读取用户失败', true);
  if(srvData.subs !== SRV_STALE) return;
  subsState = {subs: [], nodes: [], err: msg || '读取用户失败'};
  srvData.subs = srvCur;
  renderSubs();
}

function renderSubs(){
  // 添加用户只许主面板：切到子机、或本机本身是已配对子机时隐藏入口（后端也拒绝）。
  const subNewBtn = $('#subNew');
  if(subNewBtn) subNewBtn.hidden = srvCur !== 'local' || subsState.can_add_user === false;
  const box = $('#subs');
  if(srvData.subs === SRV_STALE){ // 刚切过来，新 VPS 的用户还没读回来
    $('#scount').textContent = '';
    srvPaneMsg('subs', '读取中…');
    return;
  }
  const list = subsState.subs || [];
  if(subsState.err && !list.length){ // 当前 VPS 的用户没读到（离线 / 面板未运行）
    $('#scount').textContent = '';
    srvPaneMsg('subs', '读取失败：' + subsState.err);
    return;
  }
  const xs = (typeof xState !== 'undefined' && srvCur === 'local') ? (xState.users || []) : [];
  $('#scount').textContent = (list.length + xs.length) + ' 个';
  if(!list.length && !xs.length){
    box.innerHTML = '<div class="empty small">还没有订阅用户。</div>';
    return;
  }
  box.innerHTML = (xs.length ? xUsersHTML() : '') + list.map(s => {
    const chips = (s.protocols || []).map(p => '<span class="badge">' + esc(p) + '</span>').join('');
    const traf = '已用 ' + fmtBytes(s.traffic_used);
    return '<div class="card" data-sub="' + esc(s.name) + '">'
      + '<div class="top"><span class="name">' + esc(s.name) + '</span>'
      + (s.speed_text ? '<span class="badge warn">' + esc(s.speed_text) + '</span>' : '')
      + (s.expired ? tag('bad', '已过期') : (s.expire_at ? '<span class="badge">到期 ' + esc(s.expire_at) + ' · 剩余 ' + s.days_left + ' 天</span>' : ''))
      + (s.ip_limit ? '<span class="badge">设备连接数量上限 ' + s.ip_limit + ((s.online_ips || []).length ? ' · 在线 ' + s.online_ips.length : '') + '</span>' : '')
      + '</div>'
      + '<div class="sub">' + esc(traf) + ' · ' + (s.links || []).length + ' 条节点</div>'
      + '<div class="top" style="margin-top:6px;gap:5px">' + (chips || ((s.disabled_in || []).length
          ? tag('bad', '已停用') + (s.disabled_in || []).map(p => '<span class="badge">' + esc(p) + '</span>').join('')
          : tag('bad', '没有挂任何入站'))) + '</div>'
      + '<div class="sub mono">' + esc(s.sub_url ? (s.sub_url.length > 64 ? s.sub_url.slice(0, 64) + '…' : s.sub_url) : '（订阅地址未生成）') + '</div>'
      + ((s.has_json_sub || s.has_shadowtls) && s.sub_json_url
          ? '<div class="sub mono">JSON 订阅（ShadowTLS / WireGuard）：' + esc(s.sub_json_url.length > 64 ? s.sub_json_url.slice(0, 64) + '…' : s.sub_json_url) + '</div>'
            + '<div class="hintline">' + (s.has_shadowtls ? 'ShadowTLS 节点走这个 JSON 订阅导入（Throne / sing-box），单条 shadowtls:// 链接连上也走不通。' : '')
            + (s.has_wireguard ? 'WireGuard 节点在这个 JSON 订阅里是 endpoint 出站，普通订阅里也有 wg:// 链接。' : '') + '</div>'
          : '')
      + (userLimitText(s.name) ? '<div class="ulim">' + esc(userLimitText(s.name)) + '</div>' : '')
      + '<div class="acts"><button data-sact="copy">复制订阅</button>'
      + '<button data-sact="autojoin">新节点自动加入：' + (s.auto_join ? '开' : '关') + '</button>'
      // 只挂 WireGuard 的用户限速/流量不生效，入口禁用并说明。
      + (((s.protocols || []).length && (s.protocols || []).every(p => p.startsWith('wireguard-')))
          ? '<button disabled title="只挂在 WireGuard 节点上：没有用户名身份，限速与流量限制不生效">限速/流量不支持</button>'
          : '<button data-ulimit="' + esc(s.name) + '">限速/流量</button>')
      + '<button data-sact="manage">管理</button></div></div>';
  }).join('');
}

var smName = '';
// 长链接只显示截断预览，完整链接只进剪贴板/二维码（列表卡片用）。
function linkPreview(u){
  if(!u) return '（订阅地址未生成）';
  return u.length > 96 ? u.slice(0, 96) + '…（共 ' + u.length + ' 字符）' : u;
}
// 从订阅地址里取 host[:port]。
function subHostOf(u){
  const m = String(u || '').match(/^https?:\/\/([^/]+)/i);
  return m ? m[1] : '';
}
function openSubMgr(name){
  smName = name;
  const sub = (subsState.subs || []).find(x => x.name === name) || {};
  $('#smTitle').textContent = name;
  // 详情弹窗里显示完整订阅地址（会自动换行），方便核对与复制
  const url = sub.sub_url || '';
  const urlEl = $('#smURL');
  urlEl.textContent = url || '（订阅地址未生成）';
  if(urlEl.classList) urlEl.classList.toggle('empty', !url);
  const domEl = $('#smDomain');
  if(domEl){
    const cur = (infraState && infraState.sub_domain)
      ? (infraState.sub_domain + (infraState.sub_port && infraState.sub_port !== '443' ? ':' + infraState.sub_port : ''))
      : '';
    domEl.textContent = subHostOf(url) || cur || '未设置';
  }
  // v1.5.24：挂在 ShadowTLS / WireGuard 节点上的用户多一条 JSON 订阅。
  const hasJSON = !!((sub.has_json_sub || sub.has_shadowtls) && sub.sub_json_url);
  $('#smJSONURL').hidden = !hasJSON;
  $('#smJSONURL').textContent = hasJSON ? ('JSON 订阅（ShadowTLS / WireGuard）：\n' + sub.sub_json_url) : '';
  $('#smJSONHint').hidden = !hasJSON;
  const ja = $('#smJSONActs'); if(ja) ja.hidden = !hasJSON;
  const jw = $('#smJSONWrap'); if(jw) jw.hidden = !hasJSON;
  // 节点区：挂了哪些入站 + 节点链接条数
  const protos = sub.protocols || [];
  const nodesEl = $('#smNodes');
  if(nodesEl) nodesEl.innerHTML = protos.length
    ? '<div class="smbadges">' + protos.map(x => '<span class="badge">' + esc(x) + '</span>').join('') + '</div>'
      + '<div class="smlinks">' + (sub.links || []).length + ' 条节点链接</div>'
    : '<div class="smbadges">' + ((sub.disabled_in || []).length
        ? tag('bad', '已停用') + (sub.disabled_in || []).map(x => '<span class="badge">' + esc(x) + '</span>').join('')
        : tag('bad', '没有挂任何入站')) + '</div>';
  // 限制区：逐项列出，手机上一眼看清
  const traf = '已用 ' + fmtBytes(sub.traffic_used);
  const rows = [['流量', traf]];
  if(sub.speed_text) rows.push(['限速', sub.speed_text]);
  if(sub.expired) rows.push(['到期', '已过期' + (sub.expire_at ? '（' + sub.expire_at + '）' : '')]);
  else if(sub.expire_at) rows.push(['到期', sub.expire_at + ' · 剩余 ' + sub.days_left + ' 天']);
  if(sub.ip_limit) rows.push(['设备连接数量上限', sub.ip_limit + ((sub.online_ips || []).length ? ' · 在线 ' + sub.online_ips.length : '')]);
  const limText = userLimitText(name);
  if(limText) rows.push(['限制', limText]);
  const limEl = $('#smLimits');
  if(limEl) limEl.innerHTML = rows.map(r => '<div class="smkv"><span>' + esc(r[0]) + '</span><b>' + esc(r[1]) + '</b></div>').join('');
  const wgOnly = protos.length && protos.every(x => x.startsWith('wireguard-'));
  const la = $('#smLimitActs');
  if(la) la.innerHTML = wgOnly
    ? '<button disabled title="只挂在 WireGuard 节点上：没有用户名身份，限速与流量限制不生效">限速/流量不支持</button>'
    : '<button data-ulimit="' + esc(name) + '">限速/流量</button>';
  openModal('submgr');
}

// 打开「修改订阅域名」弹窗：复用添加用户时选证书 / 通配前缀 / 端口那套表单，
// 默认选中当前订阅域名。
async function openSubSiteBox(){
  if(typeof xForm !== 'undefined' && xForm.on) closeModal('submgr');
  let certs = (infraState && infraState.certs) || [];
  if(!certs.length){
    try{ const c = await api('/api/certs'); certs = infraState.certs = c.certs || []; }catch(e){}
  }
  const wild = c => c.domain.startsWith('*.') || (c.dns_names || []).includes('*.' + c.domain);
  const names = [];
  certs.forEach(c => { if(c.domain && !c.self_signed && !names.some(x => x.domain === c.domain)) names.push(c); });
  const sel = $('#ssCert');
  sel.innerHTML = names.length
    ? names.map(c => '<option value="' + esc(c.domain) + '" data-wild="' + (wild(c) ? 1 : 0) + '">' + esc(c.domain) + '</option>').join('')
    : '<option value="">（没有证书，先申请）</option>';
  const cur = (infraState && infraState.sub_domain) || '';
  $('#ssPrefix').value = '';
  let picked = '';
  for(const c of names){
    if(c.domain === cur){ picked = c.domain; break; }
    if(c.domain.startsWith('*.') && cur.endsWith(c.domain.slice(1))){
      picked = c.domain;
      $('#ssPrefix').value = cur.slice(0, cur.length - (c.domain.length - 1));
      break;
    }
    const dn = c.dns_names || [];
    if(dn.includes('*.' + c.domain) && cur.endsWith('.' + c.domain)){
      picked = c.domain;
      $('#ssPrefix').value = cur.slice(0, cur.length - c.domain.length - 1);
      break;
    }
  }
  if(picked) sel.value = picked;
  sel.onchange = () => {
    const o = sel.selectedOptions && sel.selectedOptions[0];
    $('#ssPrefixRow').hidden = !(o && o.dataset && o.dataset.wild === '1');
  };
  sel.onchange();
  const curPort = (infraState && infraState.sub_port) || '443';
  $('#ssPort').value = curPort || '443';
  $('#ssHint').textContent = cur
    ? ('当前订阅主站：' + cur + (infraState.sub_port && infraState.sub_port !== '443' ? ':' + infraState.sub_port : ''))
    : '还没有设置订阅域名';
  openModal('subsitebox');
}

async function submitSubSite(){
  const cert = $('#ssCert').value;
  if(!cert) return toast('先申请证书', true);
  const prefix = $('#ssPrefixRow').hidden ? '' : ($('#ssPrefix').value || '').trim();
  const port = Number($('#ssPort').value) || 443;
  const btn = $('#ssGo');
  if(btn && btn.disabled) return;
  if(btn){ btn.disabled = true; btn.textContent = '保存中…'; }
  let d;
  try{ d = await postJSON('/api/nginx/subsite', {cert, prefix, port}); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(btn){ btn.disabled = false; btn.textContent = '保存并生效'; }
  if(!d || d.error) return toast((d && d.error) || '保存失败', true);
  closeModal('subsitebox');
  const dom = d.sub_domain || '';
  const p = d.sub_port || '';
  toast('订阅域名已改为 ' + (dom + (p && p !== '443' ? ':' + p : '')) + '，所有用户订阅链接已同步');
  if(infraState){
    infraState.sub_domain = dom;
    infraState.sub_port = p;
  }
  try{ await loadSubs(true); }catch(e){}
  try{ await loadInfra(); }catch(e){}
  if(smName) openSubMgr(smName);
}

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-sact]');
  if(!btn) return;
  const card = btn.closest('[data-sub]');
  if(!card) return;
  const name = card.dataset.sub;
  const sub = (subsState.subs || []).find(x => x.name === name);
  const act = btn.dataset.sact;
  if(act === 'copy'){
    if(!sub || !sub.sub_url) return toast('没有订阅地址', true);
    return copy(sub.sub_url);
  }
  if(act === 'autojoin'){
    const d = await postJSON('/api/subs/autojoin', {name, on: !(sub && sub.auto_join)});
    if(d && d.error) return toast(d.error, true);
    toast('新节点自动加入已' + (d.auto_join ? '开启' : '关闭'));
    return loadSubs(true);
  }
  if(act === 'manage') openSubMgr(name);
});

// 用户卡片整卡点击进详情（点按钮走按钮自己的动作）
document.addEventListener('click', e => {
  if(e.target.closest && e.target.closest('button')) return;
  const card = e.target.closest && e.target.closest('[data-sub]');
  if(card) openSubMgr(card.dataset.sub);
});

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-smact]');
  if(!btn || !smName) return;
  const name = smName;
  const sub = (subsState.subs || []).find(x => x.name === name);
  const act = btn.dataset.smact;
  if(act === 'copy' || act === 'copyjson'){
    const u = act === 'copy' ? (sub && sub.sub_url) : (sub && sub.sub_json_url);
    if(!u) return toast('没有订阅地址', true);
    return copy(u);
  }
  if(act === 'qr' || act === 'qrjson'){
    const u = act === 'qr' ? (sub && sub.sub_url) : (sub && sub.sub_json_url);
    if(!u) return toast('没有订阅地址', true);
    return showLinkQR({dataset: {link: u}}, name + (act === 'qrjson' ? ' JSON 订阅' : ' 订阅'));
  }
  if(act === 'links'){
    $('#logtitle').textContent = '节点链接 · ' + name;
    $('#logtext').value = ((sub && sub.links) || []).join('\n');
    $('#logcopy').onclick = () => copy($('#logtext').value);
    return openModal('logbox');
  }
  const ask = {
    rebuild: '重建 ' + name + '？',
    uuid: '重置 ' + name + ' 所有入站的 UUID？已导入的客户端要重新拉订阅。',
    path: '重置 ' + name + ' 的订阅路径？旧订阅地址会失效。',
    delete: '删除用户 ' + name + '？'
  }[act];
  if(!ask || !(await confirmBox(ask))) return;
  const all = document.querySelectorAll('#submgr [data-smact]');
  all.forEach(b => b.disabled = true);
  let d;
  try{
    d = act === 'delete'
      ? await postJSON('/api/subs/delete', {name})
      : await postJSON('/api/subs/rebuild', {name, reset: act === 'rebuild' ? '' : act});
  }catch(err){ d = {error: '请求失败'}; }
  all.forEach(b => b.disabled = false);
  if(d.error) return toast(d.error, true);
  if(act === 'delete'){ closeModal('submgr'); toast('已删除'); loadSubs(); loadNodes(true); return; }
  toast({rebuild: '已重建', uuid: 'UUID 已重置', path: '订阅路径已重置'}[act]);
  await loadSubs();
  openSubMgr(name);
  loadNodes(true);
});

async function submitSubAdd(only){
  if(typeof xForm !== 'undefined' && xForm.on) return xSubmit();
  const go = $('#saGo');
  if(go.disabled) return;
  const files = Array.isArray(only) ? only
    : Array.from(document.querySelectorAll('#saFiles input:checked')).map(i => i.value);
  if(!files.length) return toast('至少选一个入站', true);
  const body = {name: $('#saName').value.trim(), uuid: $('#saUUID').value.trim(), files};
  if(!$('#saSite').hidden){
    if(!$('#saCert').value) return toast('先申请证书', true);
    body.sub_cert = $('#saCert').value;
    body.sub_prefix = $('#saPrefixRow').hidden ? '' : $('#saPrefix').value.trim();
    body.sub_port = Number($('#saPort').value);
  }
  go.disabled = true; go.textContent = '创建中…';
  let d;
  try{ d = await postJSON('/api/subs/add', body); }
  catch(e){ d = {error: '请求失败'}; }
  go.disabled = false; go.textContent = '创建';
  if(d.error){ toast(d.error, true); loadSubs(true); return; }
  closeModal('subadd');
  const sub = d.sub || {};
  toast('已创建 ' + (sub.name || ''));
  loadSubs(); loadNodes(true); loadInfra();
  $('#logtitle').textContent = '订阅 · ' + (sub.name || '');
  $('#logtext').value = (sub.sub_url || '（订阅地址未生成）') + '\n\n' + (sub.links || []).join('\n');
  $('#logcopy').onclick = () => copy(sub.sub_url || $('#logtext').value);
  openModal('logbox');
}

// ================= Nginx 与证书 =================

var infraState = {status: {}, sub_domain: '', sub_port: '', sites: [], certs: [], zones: [], cf: {}, autoRenew: {enabled: true}};

async function loadInfra(){
  const gen = srvGen;
  // 读取失败不能静默显示空数据（用户会以为站点/证书全没了）：记下失败，
  // 渲染完弹一句提示。loadInfra 只在切页/操作后调用，不会轮询刷屏。
  let loadErr = '';
  const grab = p => p.catch(e => { loadErr = String((e && e.message) || e); return {}; });
  const [st, sites, certs, cf, creds] = await Promise.all([
    grab(api('/api/nginx/status')),
    grab(api('/api/nginx/sites')),
    grab(api('/api/certs')),
    grab(api('/api/cf')),
    grab(api('/api/cf/creds'))
  ]);
  if(srvStale(gen)) return; // 这几包是上一台 VPS 的，切走了就别画
  if(loadErr && !(sites.sites || []).length && !(certs.certs || []).length){
    // 这台一台都读不到（离线 / 面板未运行）：别画成「没有站点、没有证书」
    srvPaneMsg('ngxstatus', '读取失败：' + loadErr);
    srvPaneMsg('ngxsites', '');
    srvPaneMsg('certs', '读取失败：' + loadErr);
    srvData.infra = srvCur;
    toast('读取 Nginx/证书数据失败：' + loadErr, true);
    return;
  }
  if(loadErr) toast('读取 Nginx/证书数据失败：' + loadErr, true);
  srvData.infra = srvCur;
  infraState.status = st.status || {};
  infraState.sub_domain = st.sub_domain || '';
  infraState.sub_port = st.sub_port || '';
  infraState.sites = sites.sites || [];
  infraState.certs = certs.certs || [];
  infraState.zones = certs.zones || cf.zones || [];
  if(certs.auto_renew) infraState.autoRenew = certs.auto_renew;
  infraState.cf = cf;
  infraState.cfCreds = creds || {};
  renderNginx();
  renderCerts();
  renderCF();
}

function renderNginx(){
  const st = infraState.status || {};
  const box = $('#ngxstatus');
  const badges = [];
  badges.push(st.installed ? tag('ok', '已安装') : tag('bad', '未安装'));
  if(st.installed) badges.push(st.active ? tag('ok', '运行中') : tag('', '已停止'));
  badges.push(st.test_ok ? tag('ok', 'nginx -t 通过') : tag('bad', '配置有错'));
  if(st.version) badges.push(tag('', st.version));
  box.innerHTML = '<div class="card"><div class="top"><span class="name">Nginx</span>'
    + badges.join('') + '</div>'
    + (infraState.sub_domain
      ? ('<div class="sub">订阅主站 ' + esc(infraState.sub_domain) + (infraState.sub_port ? ':' + esc(infraState.sub_port) : '') + '</div>') : '')
    + (st.test_err ? '<div class="errline">' + esc(st.test_err) + '</div>' : '')
    + '</div>';

  const sites = infraState.sites || [];
  $('#ngxsites').innerHTML = sites.map(s => {
    const listen = (s.listen || []).join(' ');
    const names = (s.server_names || []).join(' ');
    const target = (s.proxy_pass || [])[0] || '';
    return '<div class="card" data-site="' + esc(s.name) + '" data-usersite="' + (s.user_site ? '1' : '0') + '">'
      + '<div class="nrow" style="margin-top:0"><div class="nbadges"><span class="name">' + esc(s.name) + '</span>'
      + (s.protected ? tag('warn', '脚本维护') : '')
      + (s.user_site ? tag('', '订阅片段') : '')
      + '</div><div class="nacts"><button data-gact="edit">编辑</button></div></div>'
      + '<div class="sub">' + esc(listen || '—') + (names ? ' · ' + esc(names) : '')
      + (target ? ' → ' + esc(target) : '') + '</div></div>';
  }).join('') || '<div class="empty small">conf.d 里还没有站点</div>';
}

function autoRenewTag(c){
  // v1.7.90：有内置引擎时按 auto_renew_engine 如实显示（内置 / 内置+定时 / crontab）；
  // 没有该字段（旧数据 / 测试桩）时回退旧逻辑。标签仍只有一个，不撑宽卡片。
  if(c && c.auto_renew_engine === 'builtin') return tag('ok', '自动续期：内置');
  if(c && c.auto_renew_engine === 'builtin+crontab') return tag('ok', '自动续期：内置+定时');
  if(c && c.auto_renew_engine === 'crontab') return tag('ok', '自动续期：crontab');
  if(c.auto_renew === 'on') return tag('ok', '自动续期：已开启');
  if(c.auto_renew === 'off') return tag('warn', '自动续期：未开启');
  if(c.auto_renew === 'na') return tag('', '自动续期：不适用');
  return '';
}

// ---- v1.7.90：证书内置自动续期状态与续期日志（只放在弹窗里，不动卡片） ----
function fmtCertTime(s){
  return String(s || '').replace('T', ' ').replace(/([+-]\d\d:\d\d|Z)$/, '').slice(0, 19);
}
function certAutoGlobalEnabled(){
  const a = infraState && infraState.autoRenew;
  return !a || a.enabled !== false;
}
function certAutoBarHTML(){
  const on = certAutoGlobalEnabled();
  const a = (infraState && infraState.autoRenew) || {};
  const dd = a.domain_days || 30, ih = a.ip_hours || 72;
  const txt = on
    ? '内置自动续期：开启（常规 <' + dd + ' 天 / IP <' + ih + ' 小时）'
    : '内置自动续期：已关闭（仍可手动续期 / crontab）';
  return '<span>' + esc(txt) + '</span>'
    + '<button type="button" id="certAutoGlobalBtn">' + (on ? '关闭' : '开启') + '</button>';
}
function renderCertAutoBar(){
  const bar = $('#certAutoBar');
  if(!bar) return;
  bar.innerHTML = certAutoBarHTML();
  const b = $('#certAutoGlobalBtn');
  if(b) b.onclick = () => toggleCertAutoGlobal(b);
}
async function toggleCertAutoGlobal(btn){
  const next = !certAutoGlobalEnabled();
  const d = await withBusy(btn, () => postJSON('/api/certs/auto-renew', {enabled: next}));
  if(d.error) return toast(d.error, true);
  if(!infraState.autoRenew) infraState.autoRenew = {};
  infraState.autoRenew.enabled = next;
  toast(next ? '已开启内置自动续期' : '已关闭内置自动续期');
  renderCertAutoBar();
  loadInfra();
}
function certAutoInfoHTML(cert){
  const a = (infraState && infraState.autoRenew) || {};
  const dd = a.domain_days || 30, ih = a.ip_hours || 72;
  const kind = (cert && cert.renew_kind) || '';
  if(kind === 'self') return '自动续期：自签证书不参与（手动续期会重新生成密钥对，指纹会变）';
  if(kind === 'unknown') return '自动续期：无法判断签发方式，不参与';
  const off = !!(cert && cert.auto_renew_disabled);
  const gOn = certAutoGlobalEnabled();
  let s = '内置自动续期：' + (off ? '此证书已关闭' : (gOn ? '已开启' : '全局已关闭'))
    + '（常规 <' + dd + ' 天 / IP <' + ih + ' 小时）';
  const parts = [];
  if(cert && cert.last_auto_at){
    let r = '上次自动：' + fmtCertTime(cert.last_auto_at);
    if(cert.last_auto_ok === true) r += ' 成功';
    else if(cert.last_auto_ok === false) r += ' 失败';
    parts.push(r);
  }
  if(cert && cert.next_retry_at) parts.push('下次重试：' + fmtCertTime(cert.next_retry_at));
  if(cert && cert.last_auto_err) parts.push('错误：' + cert.last_auto_err);
  if(cert && cert.last_auto_skip_note) parts.push(cert.last_auto_skip_note);
  if(parts.length) s += ' · ' + parts.join(' · ');
  return s;
}
function renderRenewAuto(cert){
  const elA = $('#rnAuto');
  if(elA) elA.textContent = certAutoInfoHTML(cert);
  const btn = $('#rnAutoToggle');
  if(btn){
    const kind = (cert && cert.renew_kind) || '';
    const hide = !cert || !cert.domain || kind === 'self' || kind === 'unknown';
    btn.hidden = hide;
    if(!hide) btn.textContent = cert.auto_renew_disabled ? '开启此证书自动续期' : '关闭此证书自动续期';
  }
}
async function toggleCertAutoDomain(){
  const domain = rnDomain;
  const cert = (infraState.certs || []).find(c => c.domain === domain) || {};
  const next = !!cert.auto_renew_disabled;
  const d = await withBusy($('#rnAutoToggle'), () => postJSON('/api/certs/auto-renew', {domain, enabled: next}));
  if(d.error) return toast(d.error, true);
  cert.auto_renew_disabled = !next;
  toast(next ? '已开启该证书自动续期' : '已关闭该证书自动续期');
  renderRenewAuto(cert);
  loadInfra();
}
function certRenewLogHTML(entries){
  if(!entries.length) return '<div class="hintline">还没有续期记录。</div>';
  return entries.map(e => {
    const ok = e.result === 'ok';
    const src = e.source === 'auto' ? '自动' : '手动';
    const head = '<div class="certloghead">'
      + '<span class="certlogtime">' + esc(fmtCertTime(e.at)) + '</span>'
      + tag(ok ? 'ok' : 'bad', src + (ok ? ' 成功' : ' 失败'))
      + (e.cred_name ? '<span class="dim">凭证：' + esc(e.cred_name) + '</span>' : '')
      + '</div>';
    const sm = e.summary ? '<div class="certlogsum">' + esc(e.summary) + '</div>' : '';
    const out = e.output
      ? '<details class="certlogout"><summary>输出日志</summary><pre>' + esc(e.output) + '</pre></details>'
      : '';
    return '<div class="certlogrow">' + head + sm + out + '</div>';
  }).join('');
}
async function toggleCertRenewLog(){
  const box = $('#rnLog');
  if(!box) return;
  if(!box.hidden){ box.hidden = true; return; }
  box.hidden = false;
  box.innerHTML = '<div class="hintline">读取续期日志中…</div>';
  const d = await api('/api/certs/renew-log?domain=' + encodeURIComponent(rnDomain))
    .catch(e => ({error: String((e && e.message) || e)}));
  if(d && d.error){ box.innerHTML = '<div class="hintline bad">' + esc(d.error) + '</div>'; return; }
  box.innerHTML = certRenewLogHTML((d && d.entries) || []);
}

function renderCerts(){
  const list = infraState.certs || [];
  $('#certcount').textContent = list.length + ' 张';
  renderCertAutoBar();
  $('#certs').innerHTML = list.map(c => {
    const days = c.days;
    const cls = days < 0 ? 'bad' : days < 14 ? 'warn' : 'ok';
    return '<div class="card" data-cert="' + esc(c.domain) + '">'
      + '<div class="top"><span class="name">' + esc(c.domain) + '</span></div>'
      + '<div class="certtags">'
      + tag(cls, days < 0 ? '已过期' : '剩 ' + days + ' 天')
      + (c.self_signed ? tag('warn', '自签') : tag('ok', 'CA 签发'))
      + autoRenewTag(c) + '</div>'
      + '<div class="sub">到期 ' + esc(c.not_after || '读取失败') + (c.issuer ? ' · ' + esc(c.issuer) : '') + '</div>'
      + '<div class="sub">' + ((c.used_by || []).length
        ? '被 ' + esc(c.used_by.join('、')) + ' 使用'
        : '暂无入站/站点使用') + '</div>'
      + (c.self_signed ? certFpHtml(c, '自签证书 SHA256 指纹') : '')
      + '<div class="acts"><button data-cact="renew"' + (c.renewable ? '' : ' disabled title="' + esc(c.renew_tip || '无法续期') + '"') + '>续期</button><button data-cact="path">复制路径</button>'
      + (c.self_signed ? '<button data-cact="fp">复制指纹</button>' : '')
      + '<button class="danger" data-cact="del">删除</button></div></div>';
  }).join('') || '<div class="empty small">还没有证书。点「申请证书」用 Cloudflare DNS 申请，或申请 15 年 Origin CA。</div>';
}

function renderCF(){
  const cf = infraState.cf || {};
  const store = infraState.cfCreds || {};
  // v1.5.14：没有全局凭证这个概念了，只有命名凭证
  const rows = store.creds || [];
  $('#cfbox').innerHTML = '<div class="card"><div class="top"><span class="name">设置凭证</span>'
    + (cf.valid === false ? tag('bad', '凭证无效')
      : rows.length ? tag('ok', '已配置 ' + rows.length + ' 个') : tag('', '未配置')) + '</div>'
    + '<div class="dlist" style="margin-top:9px">'
    + (rows.map(c => '<div class="drow"><span class="grow">' + esc(c.name) + ' <span class="dim">' + esc(c.kind === 'global' ? 'Global Key' : 'Token') + ' · ' + esc(c.hint || '') + '</span></span>'
      + '<button data-cred-act="rename" data-id="' + esc(c.id) + '">修改</button>'
      + '<button class="danger" data-cred-act="del" data-id="' + esc(c.id) + '">删除</button></div>').join('')
      || '')
    + '</div><div class="acts"><button id="cfCredAdd">添加凭证</button></div>'
    + (cf.error ? '<div class="errline">' + esc(cf.error) + '</div>' : '')
    + ((cf.zones || []).length ? '<div class="sub">域名：' + esc((cf.zones || []).map(z => z.name).join('、')) + '</div>' : '')
    + ((cf.tunnels || []).length ? '<div class="sub">Tunnel：' + esc((cf.tunnels || []).map(t => t.name + '(' + (t.status || '?') + ')').join('、')) + '</div>' : '')
    + '</div>';
  const addBtn = $('#cfCredAdd');
  if(addBtn) addBtn.onclick = () => openCredNew();
  // v1.5.29：同上，凭证框按钮改成 data-cred-act，不再撞 app.js 的 data-cred。
  document.querySelectorAll('#cfbox [data-cred-act]').forEach(b => {
    b.onclick = () => {
      if(b.dataset.credAct === 'del') return withBusy(b, () => deleteCred(b.dataset.id));
      if(b.dataset.credAct === 'rename') return withBusy(b, () => openCredEdit(b.dataset.id));
    };
  });
}

// ---- 凭证管理 ----
// #cfcrednew 弹窗双模式：credEditId 为空 = 添加凭证；非空 = 修改凭证（保留原 id，
// 令牌/密钥留空则后端保留原值，原域名续期绑定与 acme.sh 旧令牌同步）。
let credEditId = '';
function syncCredNewKind(){
  const token = $('#ccnKind').value === 'token';
  $('#ccnTokenWrap').hidden = !token;
  $('#ccnGlobalWrap').hidden = token;
  const editing = !!credEditId;
  $('#ccnToken').placeholder = editing ? '留空则保持原令牌不变' : '粘贴 Cloudflare API Token';
  $('#ccnEmail').placeholder = editing ? '留空则保持原邮箱不变' : 'Cloudflare 登录邮箱';
  $('#ccnKey').placeholder = editing ? '留空则保持原 Key 不变' : 'Global API Key';
}
function openCredNew(){
  credEditId = '';
  $('#ccnTitle').textContent = '添加凭证';
  $('#ccnName').value = '';
  $('#ccnKind').value = 'token';
  $('#ccnToken').value = '';
  $('#ccnEmail').value = '';
  $('#ccnKey').value = '';
  if($('#ccnEditTip')) $('#ccnEditTip').hidden = true;
  syncCredNewKind();
  openModal('cfcrednew');
}
function openCredEdit(id){
  const store = infraState.cfCreds || {};
  const cur = (store.creds || []).find(c => c.id === id);
  if(!cur) return toast('凭证不存在（可能已被删除）', true);
  credEditId = id;
  $('#ccnTitle').textContent = '修改凭证';
  $('#ccnName').value = cur.name || '';
  $('#ccnKind').value = cur.kind === 'global' ? 'global' : 'token';
  $('#ccnToken').value = '';
  $('#ccnEmail').value = '';
  $('#ccnKey').value = '';
  if($('#ccnEditTip')) $('#ccnEditTip').hidden = false;
  syncCredNewKind();
  openModal('cfcrednew');
}
async function submitCredNew(){
  const kind = $('#ccnKind').value;
  const editing = !!credEditId;
  const body = {action: editing ? 'update' : 'add', name: $('#ccnName').value.trim(), kind};
  if(editing) body.id = credEditId;
  if(kind === 'token') {
    const tok = $('#ccnToken').value.trim();
    if(tok || !editing) body.token = tok;
  } else {
    const email = $('#ccnEmail').value.trim();
    const key = $('#ccnKey').value.trim();
    if(email || !editing) body.email = email;
    if(key || !editing) body.key = key;
  }
  if(!body.name) return toast('先给凭证起个名字', true);
  const d = await postJSON('/api/cf/creds', body);
  if(d.error) return toast(d.error, true);
  closeModal('cfcrednew');
  toast(editing ? ('凭证已修改：' + body.name + (d.acme_synced ? '（已同步 acme.sh 续期令牌）' : '')) : ('凭证已添加：' + body.name));
  loadInfra();
}
function credDisplayName(id){
  const store = infraState.cfCreds || {};
  const cur = (store.creds || []).find(c => c.id === id);
  return cur ? cur.name : id;
}
async function deleteCred(id){
  const name = credDisplayName(id);
  const msg = '删除凭证「' + name + '」？\n用它作默认的域名将不再有默认凭证，续期时需要重新选择。';
  if(!(await confirmBox(msg))) return;
  const d = await postJSON('/api/cf/creds', {action: 'delete', id});
  if(d.error) return toast(d.error, true);
  toast('已删除');
  loadInfra();
}

// ---- 续期选凭证 ----
// v1.5.14：没有全局凭证了；弹窗默认只显示当前默认凭证的摘要，完整列表点“更换凭证”展开。
let rnDomain = '';
let rnPickOpen = false;
let rnCreds = [];
let rnSelectedId = '';
let rnNeedsCred = true;
let rnNeeds80 = false;
// rnDefaultId：该域名已存的默认凭证 id（以前明确选过才有）；没有就是 ''，
// 摘要行只对它标“当前默认”，新选的只标“已选凭证”，不混淆。
// v1.7.62：80 端口申请的域名证书 / IP 证书、自签、webroot / 其他 acme 证书不需要 CF 凭证；
// 后端 renew_needs_cred=false 时弹窗不显示凭证区，直接可点续期（80 端口的会提示临时占用 80 端口并自动恢复）。
function certRenewNeedsCred(c){
  if(!c) return true;
  if(typeof c.renew_needs_cred === 'boolean') return c.renew_needs_cred;
  if(c.renew_kind === 'self' || c.renew_kind === 'acme_standalone' || c.renew_kind === 'acme_webroot' || c.renew_kind === 'acme_dns_other' || c.renew_kind === 'acme_generic') return false;
  return true;
}
async function openRenewModal(domain){
  rnDomain = domain;
  rnPickOpen = false;
  const cert = (infraState.certs || []).find(c => c.domain === domain) || {};
  rnNeedsCred = certRenewNeedsCred(cert);
  rnNeeds80 = !!cert.renew_needs_80;
  renderRenewAuto(cert);
  const logBox = $('#rnLog');
  if(logBox){ logBox.hidden = true; logBox.innerHTML = ''; }
  const box = $('#rnCredBox');
  if(!rnNeedsCred){
    let msg = '给证书 ' + domain + ' 续期，无需 Cloudflare 凭证。';
    if(rnNeeds80) msg += (cert.renew_hint || '续期会临时占用 80 端口：自动停掉占用 80 端口的程序、临时放行防火墙 80/tcp，完成后自动恢复原服务和防火墙。');
    else if(cert.renew_kind === 'self') msg += '将重新生成一张 10 年自签证书。';
    else msg += '将按 acme.sh 已保存的签发配置续期。';
    msg += ' 续期后会重载 nginx 与 sing-box 让新证书生效。';
    $('#rnDomain').textContent = msg;
    if(box) box.hidden = true;
    $('#rnCurrent').hidden = true;
    $('#rnList').hidden = true;
    $('#rnList').innerHTML = '';
    $('#rnChangeBtn').hidden = true;
    $('#rnAddBtn').hidden = true;
    $('#rnAdd').hidden = true;
    $('#rnGo').disabled = false;
    $('#rnGo').textContent = '开始续期';
    openModal('certrenew');
    return;
  }
  if(box) box.hidden = false;
  $('#rnCurrent').hidden = false;
  $('#rnDomain').textContent = '给证书 ' + domain + ' 续期。选一个凭证，选后该域名以后默认用它；续期后会重载 nginx 与 sing-box 让新证书生效。';
  $('#rnAdd').hidden = true;
  $('#rnName').value = ''; $('#rnToken').value = ''; $('#rnEmail').value = ''; $('#rnKey').value = '';
  $('#rnKind').value = 'token';
  syncRnKind();
  const store = await api('/api/cf/creds').catch(e => { toast('读取凭证列表失败：' + String((e && e.message) || e), true); return {}; });
  infraState.cfCreds = store || {};
  renderRenewCreds(domain, store);
  openModal('certrenew');
}
function syncRnKind(){
  const token = $('#rnKind').value === 'token';
  $('#rnTokenWrap').hidden = !token;
  $('#rnGlobalWrap').hidden = token;
}
function renderRenewCreds(domain, store){
  const named = (store && store.creds) || [];
  const defaults = (store && store.defaults) || {};
  const defId = defaults[domain] || '';
  rnCreds = named;
  // 当前选中的：只有域名以前明确选过的默认才预选；没有已存默认时不自动选
  // 第一个凭证——自动选中的会被当成“明确选择”发给后端并记成默认，导致
  // 给一个域名续期选的凭证扩散成所有域名的默认（v1.5.24 修）。
  const hasDefault = defId !== '' && named.some(c => c.id === defId);
  rnDefaultId = hasDefault ? defId : '';
  rnSelectedId = hasDefault ? defId : '';
  rnPickOpen = false;
  $('#rnList').innerHTML = named.map(c => '<label class="chk" style="margin-bottom:8px"><input type="radio" name="rnCred" value="' + esc(c.id) + '"' + (rnSelectedId === c.id ? ' checked' : '') + '> ' + esc(c.name) + ' <span class="dim">' + esc(c.kind === 'global' ? 'Global Key' : 'Token') + ' · ' + esc(c.hint || '') + '</span>' + (defId === c.id ? ' <span class="dim">（当前默认）</span>' : '') + '</label>').join('');
  // 默认只显示摘要，完整列表收起；没有任何凭证时直接展开新增表单
  $('#rnList').hidden = true;
  const changeBtn = $('#rnChangeBtn');
  if(changeBtn){ changeBtn.hidden = !named.length; changeBtn.textContent = '更换凭证'; }
  if(!named.length) $('#rnAdd').hidden = false;
  // 已有凭证时也允许在弹窗里再加一个（加完可直接选它续期，不用先去设置凭证区）
  const addBtn = $('#rnAddBtn');
  if(addBtn) addBtn.hidden = !named.length;
  renderRnCurrent();
  $('#rnGo').disabled = false;
  $('#rnGo').textContent = '开始续期';
}
// 摘要行：区分“已存默认”和“本次新选”——只有以前明确选过的才叫“当前默认”，
// 新选的标明续期成功后才会成为默认；都没选就显示未选择。
function renderRnCurrent(){
  const el = $('#rnCurrent');
  if(!el) return;
  const cur = rnCreds.find(c => c.id === rnSelectedId);
  if(!cur){
    el.innerHTML = '未选择默认凭证';
    return;
  }
  const kind = esc(cur.kind === 'global' ? 'Global Key' : 'Token');
  const hint = esc(cur.hint || '');
  if(rnDefaultId !== '' && rnSelectedId === rnDefaultId){
    el.innerHTML = '当前默认：' + esc(cur.name) + ' <span class="dim">（' + kind + ' · ' + hint + '）</span>';
  } else {
    el.innerHTML = '已选凭证：' + esc(cur.name) + ' <span class="dim">（' + kind + ' · ' + hint + '）</span>（续期成功后将成为该域名的默认凭证）';
  }
}
async function submitRenew(){
  const btn = $('#rnGo');
  const body = {domain: rnDomain};
  if(rnNeedsCred){
    const sel = document.querySelector('#rnList input[name="rnCred"]:checked');
    // 没有任何凭证可选：走内嵌新增表单
    if(!sel){
      if(!$('#rnAdd').hidden) return submitRenewAdd();
      return toast('先选一个凭证', true);
    }
    if(sel.value) body.cred_id = sel.value;
  }
  const msg = rnNeeds80
    ? '立即续期证书 ' + rnDomain + '？\n续期期间会临时停用占用 80 端口的程序并临时放行防火墙 80/tcp，完成后自动恢复原服务并撤回临时规则；随后重载 nginx 与 sing-box 让新证书生效。'
    : '立即续期证书 ' + rnDomain + '？\n续期后会重载 nginx 与 sing-box 让新证书生效。';
  if(!(await confirmBox(msg))) return;
  btn.disabled = true; btn.textContent = '续期中…';
  const d = await postJSON('/api/certs/renew', body);
  btn.disabled = false; btn.textContent = '开始续期';
  if(d.error) return toast(d.error, true);
  closeModal('certrenew');
  toast('已续期：' + rnDomain + '，到期 ' + ((d.cert && d.cert.not_after) || ''));
  loadInfra(); loadNodes(true);
}
async function submitRenewAdd(){
  const kind = $('#rnKind').value;
  const body = {action: 'add', name: $('#rnName').value.trim(), kind};
  if(kind === 'token') body.token = $('#rnToken').value.trim();
  else { body.email = $('#rnEmail').value.trim(); body.key = $('#rnKey').value.trim(); }
  if(!body.name) return toast('先给凭证起个名字', true);
  const d = await postJSON('/api/cf/creds', body);
  if(d.error) return toast(d.error, true);
  toast('凭证已添加');
  const store = await api('/api/cf/creds').catch(e => { toast('读取凭证列表失败：' + String((e && e.message) || e), true); return {}; });
  infraState.cfCreds = store || {};
  renderRenewCreds(rnDomain, store);
  // 刚加的默认选中
  const radios = document.querySelectorAll('#rnList input[name="rnCred"]');
  if(d.cred && d.cred.id){
    radios.forEach(r => { r.checked = (r.value === d.cred.id); });
  }
  // 刚加的成为本次续期的选中项，摘要跟着更新，列表收起；rnDomain 不动，仍是正在续期的域名
  if(d.cred && d.cred.id) rnSelectedId = d.cred.id;
  renderRnCurrent();
  rnPickOpen = false;
  $('#rnList').hidden = true;
  const changeBtn = $('#rnChangeBtn');
  if(changeBtn) changeBtn.textContent = '更换凭证';
  $('#rnAdd').hidden = true;
  // 设置凭证区也要立刻刷新：之前只刷了弹窗里的列表，背后的设置区还停在添加前，
  // 加完回头看就以为没加上（尤其续期失败、没走 loadInfra 时）。
  renderCF();
}

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-gact],[data-cact]');
  if(!btn) return;
  if(btn.dataset.gact === 'edit'){
    const card = btn.closest('[data-site]');
    return withBusy(btn, () => openSiteEditor(card.dataset.site, card.dataset.usersite === '1'));
  }
  if(btn.dataset.gact === 'del'){
    const card = btn.closest('[data-site]');
    const name = card.dataset.site;
    if(!(await confirmBox('删除 ' + name + '？文件会挪进回收目录，nginx -t 不过会自动还原。'))) return;
    const d = await withBusy(btn, () => postJSON('/api/nginx/delete', {name, user_site: card.dataset.usersite === '1'}));
    if(d.error) return toast(d.error, true);
    toast('已删除'); loadInfra();
    return;
  }
  if(btn.dataset.cact === 'renew'){
    const card = btn.closest('[data-cert]');
    const domain = card.dataset.cert;
    if(btn.disabled) return;
    openRenewModal(domain);
    return;
  }
  if(btn.dataset.cact === 'path'){
    const card = btn.closest('[data-cert]');
    const c = (infraState.certs || []).find(x => x.domain === card.dataset.cert);
    if(c) copy(c.cert_path + '\n' + c.key_path);
    return;
  }
  if(btn.dataset.cact === 'fp'){
    const card = btn.closest('[data-cert]');
    const c = (infraState.certs || []).find(x => x.domain === card.dataset.cert);
    const f = certFpFields(c);
    if(f && f.colon) copy(f.colon);
    return;
  }
  if(btn.dataset.cact === 'del'){
    const card = btn.closest('[data-cert]');
    const domain = card.dataset.cert;
    if(!(await confirmBox('删除证书 ' + domain + '？\n目录会挪进回收目录；被入站/站点用着的会拒绝删除。'))) return;
    const delDNS = await confirmBox('同时删除 Cloudflare 上这个域名的 DNS 记录？');
    const d = await withBusy(btn, () => postJSON('/api/certs/delete', {domain, delete_dns: delDNS}));
    if(d.error) return toast(d.error, true);
    toast(d.note || '已删除'); loadInfra(); loadNodes(true);
  }
});

async function openSiteEditor(name, userSite){
  const d = await api('/api/nginx/site?name=' + encodeURIComponent(name) + (userSite ? '&user=1' : ''));
  if(d.error) return toast(d.error, true);
  $('#nstitle').textContent = name;
  $('#nsname').value = name;
  $('#nsuser').value = userSite ? '1' : '0';
  $('#nscontent').value = d.content || '';
  $('#nssave').disabled = !!d.protected;
  $('#nsdel').hidden = !!d.protected;
  $('#nshint').textContent = d.protected
    ? '这个文件由 sing-box-08.sh 维护，网页只读。'
    : '保存前会跑 nginx -t，不通过自动还原。';
  openModal('ngxsite');
}

async function submitSite(){
  const name = $('#nsname').value.trim();
  const d = await postJSON('/api/nginx/save', {
    name, content: $('#nscontent').value, user_site: $('#nsuser').value === '1'
  });
  if(d.error) return toast(d.error, true);
  closeModal('ngxsite');
  toast('已保存并重载 nginx');
  loadInfra();
}

async function openProxySheet(){
  // 域名 / IP 直接从已有证书里选，不用手输
  if(!(infraState.certs || []).length){
    try{ const c = await api('/api/certs'); infraState.certs = c.certs || []; }catch(e){}
  }
  const names = [];
  (infraState.certs || []).forEach(c => { if(c.domain && !names.includes(c.domain)) names.push(c.domain); });
  const ip = nodesState.public_ip || '';
  let opts = names.map(d => '<option value="' + esc(d) + '">' + esc(d) + '</option>').join('');
  $('#pxDomain').innerHTML = opts || '<option value="">（还没有证书，先申请域名或 IP 证书）</option>';
  // IP 只能 HTTPS
  $('#pxDomain').onchange = () => {
    const isIP = /^[0-9.]+$|:/.test($('#pxDomain').value);
    if(isIP){ $('#pxTLS').checked = true; if($('#pxPort').value === '80') $('#pxPort').value = '443'; }
    $('#pxTLS').disabled = isIP;
  };
  $('#pxPort').value = '443';
  $('#pxTarget').value = '127.0.0.1:9393';
  $('#pxTLS').checked = true;
  $('#pxWS').checked = false;
  $('#pxName').value = '';
  $('#pxExtra').value = '';
  $('#pxTLS').disabled = false;
  $('#pxDomain').onchange();
  openModal('pxnew');
}

async function submitProxy(){
  const d = await postJSON('/api/nginx/proxy', {
    name: $('#pxName').value.trim(),
    domain: $('#pxDomain').value,
    listen_port: Number($('#pxPort').value),
    target: $('#pxTarget').value.trim(),
    tls: $('#pxTLS').checked,
    websocket: $('#pxWS').checked,
    extra: $('#pxExtra').value
  });
  if(d.error) return toast(d.error, true);
  closeModal('pxnew');
  toast('站点已创建并生效');
  loadInfra();
}

// 申请证书：先选凭证（命名凭证 / 临时填写），再选方式（Token / 邮箱+Key / IP）。
// 选了命名凭证就直接用它拉域名；临时填写要先填凭证验证，验证过才出域名；
// IP 证书不需要凭证。
var ciOK = false;
var ciCredLoadedFor = '';
function ciCredVal(){ const el = $('#ciCred'); return el ? el.value : ''; }
function fillCiCredSelect(){
  const el = $('#ciCred');
  if(!el) return;
  const named = ((infraState.cfCreds || {}).creds || []);
  const cur = el.value;
  el.innerHTML = '<option value="">选择凭证…</option>'
    + named.map(c => '<option value="' + esc(c.id) + '">' + esc(c.name) + '（' + esc(c.kind === 'global' ? 'Global Key' : 'Token') + '）</option>').join('')
    + '<option value="__once">临时填写…</option>';
  if(cur && (cur === '__once' || named.some(c => c.id === cur))) el.value = cur;
  else el.value = '';
}
function syncCertMode(){
  const auth = $('#ciAuth').value, ip = auth === 'ip';
  const sel = ciCredVal();
  const named = sel !== '' && sel !== '__once';
  // v1.5.14：没有全局凭证兜底了——没选命名凭证、也没填一次性凭证时不算就绪，
  // 必须先选一条凭证（否则提交到后端也会报“先选一个凭证”）。
  const ready = ip || named || (!ip && ciOK);
  $('#ciIPWrap').hidden = !ip;
  $('#ciCredWrap').hidden = ip || named || ready;
  $('#ciTokWrap').hidden = auth !== 'token';
  $('#ciGlobWrap').hidden = auth !== 'global';
  // 模式、Cloudflare 域名、前缀、泛域名都只对域名证书有意义：
  // 选 IP 证书时整个域名区隐藏，切回域名证书时再恢复显示。
  // 自签证书（self）不用凭证、不用 Cloudflare 域名，只填一个域名。
  const m = $('#ciMode').value;
  const selfMode = m === 'self';
  $('#ciCredWrap').hidden = ip || named || ready || selfMode;
  $('#ciDomWrap').hidden = ip || !ready || selfMode;
  $('#ciPrefixWrap').hidden = ip || m !== 'sub';
  $('#ciWildWrap').hidden = ip || m !== 'origin_ca';
  $('#ciSelfWrap').hidden = !selfMode;
  $('#ciGo').disabled = !(ip || ready || selfMode);
  // 选了命名凭证时用该凭证拉域名
  if(named && ciCredLoadedFor !== sel){
    ciCredLoadedFor = sel;
    $('#ciZone').innerHTML = '<option value="">正在读取域名…</option>';
    (async () => {
      const d = await postJSON('/api/cf/zones', {cred_id: sel});
      if(d.error){ toast(d.error, true); return; }
      $('#ciZone').innerHTML = (d.zones || []).map(z => '<option>' + esc(z.name || z) + '</option>').join('')
        || '<option value="">这个凭证下没有域名</option>';
    })();
  }
  if(!named) ciCredLoadedFor = '';
}
function ciReset(){
  ciOK = false;
  ciCredLoadedFor = '';
  clearCFOnce('ci');
  fillCiCredSelect();
  syncCertMode();
}
async function ciVerify(){
  const btn = $('#ciVerify');
  const body = cfOnceBody('ci');
  if($('#ciAuth').value === 'token') delete body.cf_email, delete body.cf_key;
  else delete body.cf_token;
  if(!body.cf_token && !(body.cf_email && body.cf_key)) return toast('先填凭证', true);
  btn.disabled = true; btn.textContent = '验证中…';
  try{
    if($('#ciSave').checked){
      const name = ($('#ciName').value || '').trim();
      if(!name) return toast('先给凭证起个名字', true);
      const save = {action: 'add', name, kind: $('#ciAuth').value};
      if(save.kind === 'token') save.token = body.cf_token;
      else { save.email = body.cf_email; save.key = body.cf_key; }
      const d = await postJSON('/api/cf/creds', save);
      if(d.error) return toast(d.error, true);
      clearCFOnce('ci');
      await loadInfra();
      // 选中刚保存的命名凭证，用它拉域名（不再走已废弃的全局凭证接口）
      fillCiCredSelect();
      if(d.cred && d.cred.id) $('#ciCred').value = d.cred.id;
      ciOK = false;
    } else {
      const d = await postJSON('/api/cf/zones', body);
      if(d.error) return toast(d.error, true);
      $('#ciZone').innerHTML = (d.zones || []).map(z => '<option>' + esc(z.name || z) + '</option>').join('')
        || '<option value="">这个凭证下没有域名</option>';
      ciOK = true;
    }
    syncCertMode();
  } catch(e){
    toast('验证失败：' + String((e && e.message) || e), true);
  } finally { btn.disabled = false; btn.textContent = '验证'; }
}
function openCertIssue(){
  // IP 证书下拉：只列公网 IP（公网 IPv4 在最前，后面是本机网卡上的公网地址）；
  // 一个都没有就提示未检测到公网 IP。老版本接口没有 ips 时退回只显示公网 IP。
  const ips = (nodesState.ips && nodesState.ips.length ? nodesState.ips : (nodesState.public_ip ? [nodesState.public_ip] : []));
  $('#ciIP').innerHTML = ips.length ? ips.map(ip => '<option>' + esc(ip) + '</option>').join('') : '<option value="">（未检测到公网 IP）</option>';
  $('#ciAuth').value = (infraState.cf && infraState.cf.configured && infraState.cf.kind) || 'token';
  $('#ciAuth').onchange = ciReset;
  $('#ciCred').onchange = () => { ciOK = false; clearCFOnce('ci'); syncCertMode(); };
  $('#ciMode').onchange = syncCertMode;
  $('#ciMode').value = 'sub';
  $('#ciSave').checked = false;
  $('#ciName').value = '';
  $('#ciPrefix').value = '';
  $('#ciWild').checked = false;
  $('#ciSelfDomain').value = '';
  $('#ciLog').value = '';
  $('#ciLog').hidden = true;
  ciReset();
  openModal('certnew');
}

async function submitCertIssue(){
  const btn = $('#ciGo');
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = '申请中…（可能要 1-2 分钟）';
  const credSel = ciCredVal();
  // 自签证书：只传 mode + domain，不用凭证、不用 Cloudflare 域名。
  let reqBody;
  if($('#ciMode').value === 'self' && $('#ciAuth').value !== 'ip'){
    const domain = $('#ciSelfDomain').value.trim();
    if(!domain){ btn.disabled = false; btn.textContent = old; return toast('先填域名', true); }
    reqBody = {mode: 'self', domain};
  } else {
    reqBody = Object.assign({
      zone: $('#ciZone').value,
      mode: $('#ciAuth').value === 'ip' ? 'ip' : $('#ciMode').value,
      prefix: $('#ciPrefix').value.trim(),
      wildcard: $('#ciWild').checked,
      ip: $('#ciIP').value
    }, $('#ciAuth').value === 'ip' ? {} : (credSel !== '' && credSel !== '__once' ? {cred_id: credSel} : cfOnceBody('ci')));
  }
  const d = await postJSON('/api/certs/issue', reqBody);
  btn.disabled = false;
  btn.textContent = old;
  if(!d.error) clearCFOnce('ci');
  if(d.error){
    $('#ciLog').value = d.error;
    $('#ciLog').hidden = false;
    return toast('申请失败，看下面的日志', true);
  }
  $('#ciLog').value = d.log || '';
  $('#ciLog').hidden = !d.log;
  toast('证书已签发：' + (d.cert && d.cert.domain || ''));
  loadInfra(); loadNodes(true);
}

function fillZoneSelect(sel){
  const el = $(sel);
  if(!el) return;
  const zones = infraState.zones || [];
  if(!zones.length){
    el.innerHTML = '<option value="">（没有拉到域名，先配置 Cloudflare 凭证）</option>';
    return;
  }
  el.innerHTML = zones.map(z => '<option value="' + esc(z.name) + '">' + esc(z.name) + '</option>').join('');
}

// v1.5.23：域名只在点开 CDN/隧道且有凭证时才拉。以前点“管理”就通过
// ensureZones 预拉 /api/cf（有凭证时 4 次 CF 往返，点一下等 3 秒），
// 现在挪到这里：有已保存凭证就用它调 /api/cf/zones 拉一次；
// 没凭证不发请求，直接显示提示（fillZoneSelect 的行为不变）。
function loadZoneSelectOnOpen(prefix, sel){
  if(cfSavedCredVal(prefix)){ cfCredLoadZones(prefix, [sel], true); return; }
  fillZoneSelect(sel);
}

// ================= 系统 =================

var sysState = null;

async function loadSystem(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/system');
    if(srvStale(gen)) return;
    if(d.error){ systemFailed(d.error, quiet); return; }
    sysState = d;
    srvData.system = srvCur;
    renderSystem();
  }catch(e){ systemFailed(String((e && e.message) || e), quiet); }
}

// 读系统信息失败：切过来还没读到就把原因写在卡片位置，别让「读取中」一直转
function systemFailed(msg, quiet){
  if(!quiet) toast(msg || '读取系统信息失败', true);
  if(srvData.system !== SRV_STALE) return;
  srvData.system = srvCur;
  srvPaneMsg('sysinfo', '读取失败：' + (msg || '读取系统信息失败'));
  srvPaneMsg('services', '');
  srvPaneMsg('firewall', '');
}

function renderSystem(){
  if(!sysState) return;
  const o = sysState.overview || {};
  $('#sysinfo').innerHTML = '<div class="kvgrid">'
    + kv('版本', o.version || '—') + kv('sing-box', o.singbox_version || '—')
    + kv('入站', o.node_count || 0) + kv('用户', o.user_count || 0)
    + kv('配置文件', o.conf_count || 0) + (o.firewall === 'drop' ? kv('防火墙', '开启（drop）') : kv('防火墙', '未拦截', 'bad'))
    + '</div>';

  // v1.5.28：cf隧道卡片直接拼在 sing-box 服务卡片下面（不是全部服务卡之后）。
  const svcCards = (sysState.services || []).map(s => {
    const init = s.init ? ' · ' + s.init : '';
    const en = s.enabled ? ' · 开机自启' : '';
    return '<div class="card" data-unit="' + esc(s.name) + '">'
      + '<div class="top"><span class="name">' + esc(s.label) + '</span>'
      + (s.active ? tag('ok', '运行中') : tag('', '已停止'))
      + (s.installed ? '' : tag('bad', '没装')) + '</div>'
      + '<div class="sub">' + esc((s.uptime ? '运行 ' + s.uptime : '') + init + en + (s.pid ? ' · PID ' + s.pid : '')) + '</div>'
      + '<div class="acts">'
      + '<button data-svc="start">启动</button><button data-svc="stop">停止</button>'
      // v1.5.32：fanout 卡片不出“重载”按钮——fanout 的 systemd 单元里没有
      // ExecReload，点重载会先失败、然后 controlService 静默改成重启面板，
      // toast 还写“reload 完成”，是个假按钮；sing-box 与 nginx 照常出
      // （nginx 是 systemctl reload 不掉线重读配置）。
      + '<button data-svc="restart">重启</button>' + (s.name === 'fanout' ? '' : '<button data-svc="reload">重载</button>')
      + '<button data-svc="logs">日志</button><button data-svc="update">更新</button></div></div>';
  });
  const sbIdx = (sysState.services || []).findIndex(s => s.name === 'sing-box');
  if(sbIdx >= 0) svcCards.splice(sbIdx + 1, 0, quickCardHTML(sysState.quick || []));
  else svcCards.push(quickCardHTML(sysState.quick || []));
  $('#services').innerHTML = svcCards.join('');

  const fw = sysState.firewall || {};
  const allowed = fw.allowed || [];
  $('#fwcount').textContent = allowed.length + ' 个端口';
  $('#firewall').innerHTML = '<div class="card"><div class="top"><span class="name">已放行端口</span>'
    // v1.7.4：没开拦截（input 策略不是 drop）就报红色「未拦截」，不能是绿色的「未拦截」
    + (fw.available ? (fw.policy === 'drop' ? tag('warn', '防火墙已开启') : tag('bad', '防火墙未拦截')) : tag('bad', '没有 nft'))
    + '<button class="fwmgrbtn" data-fwmgr="1">防火墙管理</button>'
    + '</div>'
    + '<div class="dlist" style="margin-top:9px">'
    + (allowed.map(p => {
      const protos = [];
      if(p.tcp) protos.push('TCP');
      if(p.udp) protos.push('UDP');
      const mode = fwIPModeText(p);
      return '<div class="drow"><span class="grow">:' + p.port + ' <span class="dim">' + protos.join('+') + (mode ? ' · ' + esc(mode) : '') + (p.process ? ' · ' + esc(p.process) : '') + '</span></span>'
        + tag('ok', '已放行')
        + '<button data-fwmanage="' + p.port + '">管理</button></div>';
    }).join('') || '<div class="hintline">还没有放行的端口</div>')
    + '</div></div>';


  renderOplog(sysState.ops);
}

// v1.5.28：cf隧道卡片。数据源是隧道入站（/api/system 的 quick，见 listQuickTunnels）：
// 没有单元文件的隧道入站也列出来（已停止、还没有分配域名，行尾有启动按钮）；
// 单元文件在、入站文件没了的孤儿单元标“入站已删除”，行尾只给停止（拆单元）与日志。
// v1.5.29：改成和 sing-box / nginx / fanout 三张服务卡一样的扁平结构——
// 每条隧道一行灰色小字（种类-编号 · 域名）+ 失败原因红字 + 一行按钮，
// 多条之间用细分隔线隔开；卡片标题行带总状态标签（任一隧道在跑就是“运行中”，
// 否则“已停止”）。每条隧道行尾：启动/停止（按状态只显示一个）+ 重启 + 重载
// + 日志 + 诊断；卡片底部只有一个“更新”按钮；一个隧道都没有时也显示底部按钮。
// v1.5.30：隧道行上不再放“运行中/已停止”标签（运行状态由按钮与标题行总状态
// 标签体现），名字与域名合并到同一行灰色小字里；底部“更新 cloudflared”改名
// “更新”，“查看守护日志”按钮删掉（后端 /api/quick/watchdog-log 接口留着）。
// v1.5.31：灰色小字那行改成和服务卡一样的运行时间（名字与域名不再显示在
// 卡片上，点行进管理弹窗看；停了显示“已停止”）；全部按钮放一行——
// 启动/停止 + 重启 + 重载 + 日志 + 诊断 + 更新（6 个，与服务卡一样），
// 下面不再单独留一行；只有孤儿行或没有隧道时，底部才留一个“更新”按钮。
function quickCardHTML(q){
  const list = q || [];
  const anyOn = list.some(t => t.active);
  const rows = list.map(t => {
    const orphan = !!t.orphan;
    let sub = t.active ? ('运行 ' + (t.uptime || '')).trim() : '已停止';
    if(t.init) sub += ' · ' + t.init;
    if(t.enabled) sub += ' · 开机自启';
    if(t.pid) sub += ' · PID ' + t.pid;
    const btns = orphan
      ? '<button data-quick="stop">停止</button><button data-quick="log">日志</button>'
      : (t.active ? '<button data-quick="stop">停止</button>' : '<button data-quick="start">启动</button>')
        + '<button data-quick="restart">重启</button><button data-quick="reload">重载</button><button data-quick="log">日志</button><button data-quick="diag">诊断</button><button data-qupdate="1">更新</button>';
    return '<div class="qitem" data-quick-file="' + esc(t.file) + '" data-quick-unit="' + esc(t.unit) + '"' + (orphan ? ' data-quick-orphan="1"' : '') + '>'
      + '<div class="sub">' + esc(sub) + (orphan ? ' ' + tag('bad', '入站已删除') : '') + '</div>'
      + (t.last_fail ? '<div class="errline" style="white-space:pre-wrap">' + esc(t.last_fail) + '</div>' : '')
      + '<div class="acts">' + btns + '</div></div>';
  }).join('');
  const hasNormal = list.some(t => !t.orphan);
  return '<div class="card"><div class="top"><span class="name">cf隧道</span>'
    + (list.length ? (anyOn ? tag('ok', '运行中') : tag('', '已停止')) : tag('', '还没有 cf 隧道')) + '</div>'
    + (list.length ? rows : '<div class="hintline">还没有 cf 隧道</div>')
    + (hasNormal ? '' : '<div class="rowbtn qupd" style="margin-top:9px"><button data-qupdate="1">更新</button></div>') + '</div>';
}

// ---- 系统页更新：fanout / sing-box / nginx ----
// v1.5.25：更新不要单独卡片，“更新”按钮放在各自的服务卡片里
// （启动 / 停止 / 重启 / 重载 / 日志 / 更新）；点按钮弹深色弹窗，
// 里面显示当前版本与最新版本，有新版才可更新，已是最新就不给更新按钮。
// 最新版本只在点更新按钮、更新完成后才去查，不跟 15 秒轮询走，
// 免得刷爆 GitHub API 限额（apt 的 Candidate 每次点开弹窗才刷新索引）。
var updKind = '';   // fanout | singbox | nginx | cloudflared
var updLatest = '';
var updPoll = 0;

function updTitle(kind){
  return kind === 'fanout' ? 'fanout 面板' : kind === 'singbox' ? 'sing-box' : kind === 'cloudflared' ? 'cloudflared' : 'nginx';
}
function updCheckPath(kind){
  return kind === 'fanout' ? '/api/update/check'
    : kind === 'singbox' ? '/api/update/singbox/check' : kind === 'cloudflared' ? '/api/update/cloudflared/check' : '/api/update/nginx/check';
}
function updApplyPath(kind){
  return kind === 'fanout' ? '/api/update/apply'
    : kind === 'singbox' ? '/api/update/singbox/apply' : kind === 'cloudflared' ? '/api/update/cloudflared/apply' : '/api/update/nginx/apply';
}
function updStatusPath(kind){
  // fanout 没有状态接口：它是同步接口，响应回来时已排队重启。
  return kind === 'singbox' ? '/api/update/singbox/status' : kind === 'cloudflared' ? '/api/update/cloudflared/status' : '/api/update/nginx/status';
}
function setUpdStatus(t){ const s = $('#updstatus'); if(s) s.textContent = t; }
function renderUpdVers(cur, latest){
  $('#updvers').innerHTML = kv('当前版本', cur || '—') + kv('最新版本', latest || '—');
}

async function openUpdateModal(kind){
  updKind = kind;
  updLatest = '';
  $('#updtitle').textContent = '更新 · ' + updTitle(kind);
  renderUpdVers('', '');
  $('#updnote').textContent = '';
  setUpdStatus('正在检查更新…');
  const go = $('#updGo');
  go.hidden = true; go.disabled = false; go.textContent = '更新';
  openModal('updbox');
  // 进行中的作业先显示阶段，不重新查版本
  if(kind !== 'fanout'){
    try{
      const s = await api(updStatusPath(kind));
      if(s && !s.done && s.stage && s.stage !== '没有进行中的更新'){
        renderUpdVers('', s.latest || '');
        setUpdStatus(s.stage + (s.detail ? '（' + s.detail + '）' : ''));
        startUpdPoll(kind);
        return;
      }
    }catch(e){}
  }
  await refreshUpdateModal();
}

// 查最新版本并填进弹窗：有新版亮起“更新到 X”，已是最新就不给更新按钮
// （sing-box 同版本号例外：同版本重打的构建版本号不变，给“重装同版本”按钮）。
async function refreshUpdateModal(){
  const kind = updKind;
  if(!kind) return;
  try{
    const st = await api(updCheckPath(kind));
    renderUpdVers(st.current || '', st.latest || '');
    if(st.error){ setUpdStatus(st.error); return; }
    // 只显示一句固定说明，不显示 Release 全文（正文很长，会撑满弹窗）。
    $('#updnote').textContent = kind === 'nginx' ? (st.notes || '来源：nginx.org mainline 源')
      : kind === 'singbox' ? ('只升版本号，不换版本类型；配置原样保留。' + (st.upgrade_hint || '建议先更新面板到最新版，再更新/重装 sing-box 内核（否则旧面板遇到新内核参数或标记可能报错提示不准确）'))
      : kind === 'cloudflared' ? '只升 cloudflared，正在跑的隧道会重启一次（域名会变）'
      : '服务会重启，界面会短暂断开。';
    if(st.has_update){
      updLatest = st.latest;
      const go = $('#updGo');
      go.hidden = false; go.disabled = false;
      go.textContent = '更新到 ' + st.latest;
      setUpdStatus(st.reinstall ? '同版本号有新构建（本机内核缺新功能标记），重装最新包' : '有新版本');
    } else if(kind === 'singbox' && st.reinstall){
      updLatest = st.latest;
      const go = $('#updGo');
      go.hidden = false; go.disabled = false;
      go.textContent = '重装同版本 ' + st.latest;
      setUpdStatus('已是最新版本号；同版本重打过构建时可重装最新包');
    } else {
      $('#updGo').hidden = true;
      setUpdStatus(st.latest ? '已是最新（' + st.latest + '）' : '已是最新');
    }
  }catch(e){
    setUpdStatus('检查更新失败：' + (e && e.message || e));
  }
}

function startUpdPoll(kind){
  if(updPoll) clearInterval(updPoll);
  updPoll = setInterval(async () => {
    let s;
    try{ s = await api(updStatusPath(kind)); }catch(err){ return; }
    if(!s) return;
    setUpdStatus(s.done
      ? (s.error ? '更新失败：' + s.error : '已更新到 ' + (s.latest || updLatest) + '，新版本已生效。')
      : (s.stage || '更新中…') + (s.detail ? '（' + s.detail + '）' : ''));
    if(s.done){
      clearInterval(updPoll); updPoll = 0;
      $('#updGo').disabled = false;
      loadSystem();
      if(!s.error) refreshUpdateModal();
    }
  }, 1000);
}

$('#updGo').onclick = async () => {
  const kind = updKind, latest = updLatest;
  if(!kind || !latest) return;
  const go = $('#updGo');
  go.disabled = true;
  if(kind === 'fanout'){
    // 复用设置页同款同步接口：后端下载替换后排队重启，响应先回来。
    setUpdStatus('正在下载新版本…');
    try{
      const r = await api('/api/update/apply', {method: 'POST'});
      if(r.restarting){
        setUpdStatus('已下载新版本，服务正在重启，几秒后刷新页面即可。');
        toast('更新中，服务重启后刷新页面');
        setTimeout(() => location.reload(), 6000);
      } else {
        setUpdStatus(r.message || '已是最新版');
        go.disabled = false;
      }
    }catch(err){
      setUpdStatus('更新失败：' + (err && err.message || err));
      go.disabled = false;
    }
    return;
  }
  // sing-box / nginx：后台作业，前端轮询看阶段。
  setUpdStatus('正在启动更新…');
  try{
    const r = await api(updApplyPath(kind), {method: 'POST'});
    if(r.error) throw new Error(r.error);
    if(!r.started){ setUpdStatus(r.message || '已是最新版'); go.disabled = false; return; }
  }catch(err){
    setUpdStatus('更新失败：' + (err && err.message || err));
    go.disabled = false;
    return;
  }
  startUpdPoll(kind);
};

function kv(label, value, cls){
  return '<div class="kvitem"><b' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(String(value)) + '</b><span>' + esc(label) + '</span></div>';
}

async function loadOplog(){
  let d;
  try{ d = await api('/api/system/oplog'); }
  catch(e){ d = {error: String((e && e.message) || e)}; }
  if(d.error) return toast('读取操作记录失败：' + d.error, true);
  renderOplog(d.ops || []);
}

function renderOplog(list){
  if(!list) return;
  $('#oplog').innerHTML = '<div class="oplist">' + (list.map(o =>
    '<div class="op">' + (o.ok ? tag('ok', 'OK') : tag('bad', '失败'))
    + '<span class="t">' + esc(o.time) + '</span><span class="a">' + esc(o.action) + '</span>'
    + '<span class="d">' + esc(o.detail || '') + '</span>'
    + (o.error ? '<span class="e">' + esc(o.error) + '</span>' : '') + '</div>').join('')
    || '<div class="hintline">还没有操作记录</div>') + '</div>';
}

document.addEventListener('click', async e => {
  const btn = e.target.closest('[data-svc]');
  if(!btn) return;
  const card = btn.closest('[data-unit]');
  const unit = card.dataset.unit;
  const act = btn.dataset.svc;
  if(act === 'update'){
    // v1.5.25：更新按钮在各自的服务卡片里，点开弹窗看当前版与最新版。
    openUpdateModal(unit === 'fanout' ? 'fanout' : unit === 'nginx' ? 'nginx' : 'singbox');
    return;
  }
  if(act === 'logs'){
    $('#logtitle').textContent = '日志 · ' + unit;
    $('#logtext').value = '读取中…';
    openModal('logbox');
    const d = await api('/api/system/logs?unit=' + encodeURIComponent(unit) + '&lines=160')
      .catch(e => ({error: String((e && e.message) || e)}));
    $('#logtext').value = d.log || d.error || '（空）';
    $('#logcopy').onclick = () => copy($('#logtext').value);
    return openModal('logbox');
  }
  if(act === 'stop' && !(await confirmBox('停止 ' + unit + '？所有节点会断开。'))) return;
  if(act === 'restart' && !(await confirmBox('重启 ' + unit + '？所有节点会断一下。'))) return;
  const d = await withBusy(btn, () => postJSON('/api/system/service', {unit, action: act}));
  if(d.error) return toast(d.error, true);
  toast(unit + ' ' + act + ' 完成');
  loadSystem();
});

// v1.5.28：cf隧道卡片上的按钮：启动 / 停止 / 重启 / 重载 / 日志 / 更新；
// 点行进管理弹窗（孤儿行没有入站文件，不进弹窗）。
// v1.5.30：卡片底部的“查看守护日志”按钮已删掉（后端 /api/quick/watchdog-log
// 接口留着），这里的 data-quicklog 处理也一并删掉。
document.addEventListener('click', async e => {
  const updBtn = e.target.closest('[data-qupdate]');
  if(updBtn){
    openUpdateModal('cloudflared');
    return;
  }
  const qb = e.target.closest('[data-quick]');
  if(qb){
    const act = qb.dataset.quick;
    if(act === 'log'){
      const row = qb.closest('[data-quick-unit]');
      const unit = row && row.dataset.quickUnit;
      if(!unit) return;
      $('#logtitle').textContent = '日志 · ' + unit.replace(/^cf-quick-/, '');
      $('#logtext').value = '读取中…';
      openModal('logbox');
      const d = await api('/api/quick/log?unit=' + encodeURIComponent(unit))
        .catch(e => ({error: String((e && e.message) || e)}));
      $('#logtext').value = (d && d.log) || (d && d.error) || '（空）';
      $('#logcopy').onclick = () => copy($('#logtext').value);
      return openModal('logbox');
    }
    const row = qb.closest('[data-quick-file]');
    const file = row && row.dataset.quickFile;
    if(act === 'diag'){
      // v1.5.29：隧道自查（孤儿行没有入站文件，不给诊断按钮，走不到这里）。
      if(!file) return;
      withBusy(qb, () => quickDiag(file));
      return;
    }
    if(!file) return;
    if(act === 'stop' && !(await confirmBox('停止这条 cf隧道？进程会退出，链接从订阅里拿掉，数据保留。'))) return;
    if(act === 'restart' && !(await confirmBox('重启这条 cf隧道？会换一个新域名，客户端要重新导入。'))) return;
    const d = await withBusy(qb, () => postJSON('/api/quick/action', {file, action: act}));
    if(d.error){ toast(d.error, true); return loadSystem(); }
    toast(act === 'start' ? 'cf隧道已启动' : act === 'stop' ? 'cf隧道已停止' : act === 'restart' ? 'cf隧道已重启' : '链接已刷新');
    return loadSystem();
  }
  const row = e.target.closest('[data-quick-file]');
  if(row && row.dataset.quickFile && !row.dataset.quickOrphan){
    switchTab('nodes');
    openNodeSheet(row.dataset.quickFile);
  }
});

// ---- 防火墙：已放行端口管理 / 放行端口 ----

// 单个 IP 限制的显示文字。
function fwIPModeOne(r){
  if(!r || !r.mode || r.mode === 'none') return '不限制';
  if(r.mode === 'custom') return '仅 ' + (r.detail || '');
  if(r.mode === 'ipv4') return '仅 IPv4';
  if(r.mode === 'ipv6') return '仅 IPv6';
  if(r.mode === 'cdn') return '仅 CDN（' + (r.detail || '') + '）';
  return r.mode;
}

// 已放行端口的 IP 限制显示：两协议一致显示一条，不一致分开显示。
function fwIPModeText(p){
  const t = p.tcp ? fwIPModeOne(p.tcp_ip) : '';
  const u = p.udp ? fwIPModeOne(p.udp_ip) : '';
  if(p.tcp && p.udp) return t === u ? t : 'TCP ' + t + ' · UDP ' + u;
  return t || u;
}

// 防火墙 IP 模式表单（协议 + IP 模式 + 特定 IP 输入 + CDN 厂商多选），prefix 区分两个弹窗。
function fwAllowFormHTML(prefix, proto, ipMode, ips, cdn){
  const cdns = cdn || ['cloudflare', 'gcore', 'aws'];
  return '<div class="row2"><label class="field"><span>协议</span><select id="' + prefix + 'Proto">'
    + '<option value="both"' + (proto === 'both' ? ' selected' : '') + '>TCP + UDP</option>'
    + '<option value="tcp"' + (proto === 'tcp' ? ' selected' : '') + '>TCP</option>'
    + '<option value="udp"' + (proto === 'udp' ? ' selected' : '') + '>UDP</option></select></label>'
    + '<label class="field"><span>允许连接的 IP</span><select id="' + prefix + 'IPMode">'
    + '<option value="none"' + (ipMode === 'none' ? ' selected' : '') + '>不限制</option>'
    + '<option value="custom"' + (ipMode === 'custom' ? ' selected' : '') + '>特定 IP</option>'
    + '<option value="ipv4"' + (ipMode === 'ipv4' ? ' selected' : '') + '>仅 IPv4</option>'
    + '<option value="ipv6"' + (ipMode === 'ipv6' ? ' selected' : '') + '>仅 IPv6</option>'
    + '<option value="cdn"' + (ipMode === 'cdn' ? ' selected' : '') + '>仅 CDN IP</option></select></label></div>'
    + '<div id="' + prefix + 'IPsWrap" style="margin-top:10px"' + (ipMode === 'custom' ? '' : ' hidden') + '><label class="field"><span>特定 IP（多个用空格分隔，支持 CIDR）</span><input id="' + prefix + 'IPs" type="text" placeholder="1.2.3.4 2001:db8::/32" value="' + esc(ips || '') + '"></label></div>'
    + '<div id="' + prefix + 'CDNWrap" style="margin-top:10px"' + (ipMode === 'cdn' ? '' : ' hidden') + '><div class="hintline">只允许 Cloudflare / Gcore / AWS 的回源 IP 连接</div>'
    + ['cloudflare', 'gcore', 'aws'].map(v => '<label class="chk"><input type="checkbox" id="' + prefix + 'CDN_' + v + '"' + (cdns.includes(v) ? ' checked' : '') + '> ' + (v === 'cloudflare' ? 'Cloudflare' : v === 'gcore' ? 'Gcore' : 'AWS') + '</label>').join(' ')
    + '<div class="hintline" id="' + prefix + 'CDNWarn"></div></div>';
}

// IP 模式下拉变化时切换特定 IP / CDN 输入的显示。
function fwBindIPModeForm(prefix){
  const sel = $('#' + prefix + 'IPMode');
  if(!sel) return;
  const sync = () => {
    const v = sel.value;
    const ips = $('#' + prefix + 'IPsWrap'); if(ips) ips.hidden = v !== 'custom';
    const cdn = $('#' + prefix + 'CDNWrap'); if(cdn) cdn.hidden = v !== 'cdn';
  };
  sel.addEventListener('change', sync); sync();
}

// CDN 集合状态提示：显示各厂商段数与上次同步时间；保存时后台自动同步三家。
function fwSetCDNWarn(prefix, cdn){
  const w = $('#' + prefix + 'CDNWarn');
  if(!w) return;
  const vendors = (cdn && cdn.vendors) || {};
  const seg = k => { const c = vendors[k] || [0, 0]; return (c[0] || 0) + (c[1] || 0); };
  if(cdn && cdn.total){
    w.textContent = 'CDN IP：Cloudflare ' + seg('cloudflare') + ' 段 · Gcore ' + seg('gcore') + ' 段 · AWS ' + seg('aws') + ' 段'
      + (cdn.last_update ? '（上次同步 ' + cdn.last_update + '，保存时自动同步三家）' : '（保存时自动同步三家）');
  } else {
    w.textContent = '保存时会自动同步 Cloudflare / Gcore / AWS 三家回源 IP，再应用限制。';
  }
}

// 保存返回的 CDN 同步结果拼成 toast 后缀（各厂商段数 + 失败说明）。
function fwCDNSyncText(d){
  const s = d && d.cdn_sync;
  if(!s) return '';
  const labels = {cloudflare: 'Cloudflare', gcore: 'Gcore', aws: 'AWS'};
  const parts = [];
  for(const k of ['cloudflare', 'gcore', 'aws']){
    const c = (s.counts || {})[k];
    if(c) parts.push(labels[k] + ' ' + ((c[0] || 0) + (c[1] || 0)) + ' 段');
  }
  let out = parts.length ? '；CDN IP 已同步：' + parts.join('、') : '';
  for(const k of ['cloudflare', 'gcore', 'aws']){
    if((s.failed || {})[k]){
      out += '；' + labels[k] + ' 同步失败' + ((s.kept_old || {})[k] ? '，保留旧数据' : '，集合为空');
    }
  }
  return out;
}

// 读防火墙 IP 模式表单的值。
function fwReadIPModeForm(prefix){
  const proto = ($('#' + prefix + 'Proto') || {}).value || 'both';
  const ipMode = ($('#' + prefix + 'IPMode') || {}).value || 'none';
  const ips = ($('#' + prefix + 'IPs') || {}).value || '';
  const cdn = ['cloudflare', 'gcore', 'aws'].filter(v => { const c = $('#' + prefix + 'CDN_' + v); return c && c.checked; });
  return {proto, ipMode, ips: ips.trim(), cdn};
}

// 从 CDN 详情文字里反推选中的厂商（管理弹窗初始值用）。
function fwCDNVendorsFromDetail(detail){
  const out = [];
  if(!detail) return out;
  if(detail.includes('Cloudflare')) out.push('cloudflare');
  if(detail.includes('Gcore')) out.push('gcore');
  if(detail.includes('AWS')) out.push('aws');
  return out;
}

// Gecko 包长随机（dun 公式）：max 1000-1250，min 300 到 max-250。
function geckoPktRandom(){
  const max = 1000 + Math.floor(Math.random() * 251);
  const min = 300 + Math.floor(Math.random() * (max - 250 - 300 + 1));
  return [min, max];
}
// 两组独立随机填入 prefix 的四个输入框（n / nc）。
function geckoPktFillRandom(prefix){
  const sv = geckoPktRandom(), cl = geckoPktRandom();
  $('#' + prefix + 'PktServerMin').value = sv[0];
  $('#' + prefix + 'PktServerMax').value = sv[1];
  $('#' + prefix + 'PktClientMin').value = cl[0];
  $('#' + prefix + 'PktClientMax').value = cl[1];
}
// 读两组包长并校验；不合法返回 null。
function geckoPktRead(prefix){
  const v = {
    server_min: Number($('#' + prefix + 'PktServerMin').value),
    server_max: Number($('#' + prefix + 'PktServerMax').value),
    client_min: Number($('#' + prefix + 'PktClientMin').value),
    client_max: Number($('#' + prefix + 'PktClientMax').value),
  };
  for(const k of Object.keys(v)) if(!Number.isInteger(v[k])) return null;
  if(!(v.server_min > 0 && v.server_min <= v.server_max && v.server_max <= 2048)) return null;
  if(!(v.client_min > 0 && v.client_min <= v.client_max && v.client_max <= 2048)) return null;
  return v;
}
function hy2ObfsName(t){ return t === 'gecko' ? 'Gecko' : t === 'salamander' ? 'Salamander' : (t || ''); }
function hopPart(r, i){ const p = String(r || '').split('-'); return p.length === 2 ? p[i] : ''; }

// ---- 已放行端口 → 管理 → 端口级「连接地区限制」----
// 按端口用 nftables 统一限制（对端口上的所有服务生效，不按节点拆行），
// 入口按钮复用 #nodeprov 弹窗的按端口模式（/api/firewall/provinces）。
var fwmPort = 0;

function fwAllowedEntry(port){
  const fw = (typeof sysState !== 'undefined' && sysState && sysState.firewall) || {};
  return (fw.allowed || []).find(x => Number(x.port) === Number(port)) || null;
}

function fwProvStatusText(provs, limitOr){
  const pv = (provs || []).filter(Boolean);
  if(!pv.length) return '未限制';
  return '仅允许 ' + pv.join('、') + ' 的中国 IP 连接（回环/私网除外，查不到一律丢弃）'
    + (limitOr ? '；或模式：IP 来源或地区满足一个就放行' : '');
}

var provOverrideState = null;
// v1.10.17：第一行当前连接 IP 输入框占满，第二行地区 + 修正IP + 日志；
// 已修正记录收进「日志」弹窗（#provovlogbox），不再内嵌一行条。
function provOverrideHTML(pfx){
  pfx = pfx || 'fwm';
  const d = provOverrideState || {};
  const where = d.error ? '加载失败：' + d.error
    : (d.current_country === 'FOREIGN' ? '境外' : (d.current_province || '未知地区'));
  return '<div class="drow provovbox">'
    + '<div class="provovline"><span class="provovlabel">当前连接IP:</span>'
    + '<input id="' + pfx + 'ProvOvIP" class="provovip" type="text" value="' + esc(d.current_ip || '')
    + '" placeholder="具体 IP（可改）"></div>'
    + '<div class="provovline"><span class="provovwhere">' + esc(where) + '</span>'
    + '<button id="' + pfx + 'ProvOvFix">修正IP</button>'
    + '<button id="' + pfx + 'ProvOvLog">日志</button></div></div>';
}
function provOverrideLogHTML(){
  const d = provOverrideState || {};
  if(d.error) return '<div class="hintline">加载失败：' + esc(d.error) + '</div>';
  const list = (d.overrides || []).map(o =>
    '<div class="drow"><span class="grow">已修正 ' + esc(o.prefix) + ' → ' + esc(o.province) + '</span>'
    + '<button class="danger" data-provovdel="' + esc(o.prefix) + '">删除</button></div>').join('');
  return list || '<div class="hintline">暂无已修正记录</div>';
}
// 状态变化后重画当前连接 IP 区块；日志弹窗开着时一并重画弹窗内容。
var provOvLogPfx = 'fwm';
function renderProvOverrides(pfx){
  pfx = pfx || 'fwm';
  const wrap = $('#' + pfx + 'ProvOvWrap');
  if(wrap){ wrap.innerHTML = provOverrideHTML(pfx); bindProvOverrides(pfx); }
  const logBody = $('#provovlogbody');
  if(logBody && $('#provovlogbox') && $('#provovlogbox').classList.contains('open')){
    logBody.innerHTML = provOverrideLogHTML();
    bindProvOvDeletes(provOvLogPfx);
  }
}
function openProvOverrideLog(pfx){
  pfx = pfx || 'fwm';
  provOvLogPfx = pfx;
  const logBody = $('#provovlogbody');
  if(!logBody) return;
  logBody.innerHTML = provOverrideLogHTML();
  bindProvOvDeletes(pfx);
  openModal('provovlogbox');
}
function bindProvOvDeletes(pfx){
  pfx = pfx || 'fwm';
  const logBody = $('#provovlogbody');
  if(!logBody) return;
  logBody.querySelectorAll('[data-provovdel]').forEach(b => {
    b.onclick = async () => {
      const d = await postJSON('/api/settings/province-overrides', {action: 'delete', prefix: b.dataset.provovdel});
      if(d.error) return toast(d.error, true);
      provOverrideState = d;
      renderProvOverrides(pfx);
      toast('修正已删除，恢复离线库判定');
    };
  });
}
async function loadProvOverrides(pfx){
  pfx = pfx || 'fwm';
  try{ provOverrideState = await api('/api/settings/province-overrides'); }
  catch(e){ provOverrideState = {error: String((e && e.message) || e)}; }
  renderProvOverrides(pfx);
}
function bindProvOverrides(pfx){
  pfx = pfx || 'fwm';
  const fix = $('#' + pfx + 'ProvOvFix');
  if(fix) fix.onclick = async e => {
    const ip = (($('#' + pfx + 'ProvOvIP') || {}).value || '').trim();
    if(!ip) return toast('先填要修正的 IP', true);
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/settings/province-overrides', {action: 'add', ip}));
    if(d.error) return toast(d.error, true);
    provOverrideState = d;
    renderProvOverrides(pfx);
    toast('已修正保存' + ((d.warnings || []).length ? '；警告：' + d.warnings.join('；') : ''), !!(d.warnings || []).length);
  };
  const log = $('#' + pfx + 'ProvOvLog');
  if(log) log.onclick = () => openProvOverrideLog(pfx);
}

function fwProvSectionHTML(port){
  const e = fwAllowedEntry(port) || {};
  return '<div class="sec" id="fwmProvSec"><h3>连接地区限制</h3>'
    + '<div class="drow"><span class="grow" id="fwmProvStatus">' + esc(fwProvStatusText(e.allowed_provinces || [], e.limit_or)) + '</span>'
    + '<button id="fwmProvOpen">连接地区限制</button></div>'
    + '<div id="fwmProvOvWrap">' + provOverrideHTML() + '</div>'
    + (e.risk_hint ? '<div class="hintline bad">' + esc(e.risk_hint) + '</div>' : '')
    + '<div class="hintline">通过防火墙（nftables）按端口统一限制，对该端口上的所有服务生效（节点 / 网页等）；只用离线库、查不到一律丢弃（fail-closed），不在库内的新号段需更新离线库。CDN 回源端口（仅 CDN IP 放行或挂着开 CDN 的节点）在两个都满足时不允许开启（边缘 IP 会被丢弃），关掉「两个都满足」改或模式可以；节点请用节点页「连接限制」；隧道流量来源是回环、豁免不判定；Docker 发布端口 / DNAT 转发不在此限制范围内。</div>'
    + '</div>';
}

function bindFwProvOpen(port){
  bindProvOverrides();
  loadProvOverrides();
  const b = $('#fwmProvOpen');
  if(!b) return;
  b.onclick = () => {
    const e = fwAllowedEntry(port) || {};
    return openNodeProvBoxForPort(port, e.risk_hint || '');
  };
}

// 从 #nodeprov 保存返回后只重画这一块，不重建整个 #fwmbody（保留尚未保存的 IP 表单）。
function renderFwProvSection(port){
  const wrap = $('#fwmProvWrap');
  if(!wrap) return;
  wrap.innerHTML = fwProvSectionHTML(port);
  bindFwProvOpen(port);
}

// 端口同时启用了特定 IP 限制（任协议）与地区限制时，禁止「两个都满足」，
// 后端强制按或模式（满足其一放行）。
function fwCombineLocked(p){
  if(!p) return false;
  const custom = !!((p.tcp_ip && p.tcp_ip.mode === 'custom') || (p.udp_ip && p.udp_ip.mode === 'custom'));
  const prov = (p.allowed_provinces || []).length > 0;
  return custom && prov;
}
function fwBothLockHint(){ return '同时启用特定 IP 与地区限制时不可用，当前为满足其一放行'; }
function fwBothCheckboxHTML(p){
  const locked = fwCombineLocked(p);
  return '<label class="chk"><input type="checkbox" id="fwmBoth"' + (locked ? ' disabled' : (p && p.limit_or ? '' : ' checked')) + '> 两个都满足</label>';
}
function fwBothHintHTML(p){
  const locked = fwCombineLocked(p);
  return '<div class="hintline" id="fwmBothHint"' + (locked ? '' : ' hidden') + '>' + (locked ? fwBothLockHint() : '') + '</div>';
}
// 端口地区限制保存后同步「两个都满足」开关的禁用/回显状态。
function syncFwBothSwitch(port){
  const e = fwAllowedEntry(port) || {};
  const box = $('#fwmBoth');
  if(!box) return;
  const locked = fwCombineLocked(e);
  box.disabled = locked;
  box.checked = locked ? false : !e.limit_or;
  const hint = $('#fwmBothHint');
  if(hint){
    hint.textContent = locked ? fwBothLockHint() : '';
    hint.hidden = !locked;
  }
}

// 管理已放行端口：关闭 TCP/UDP、改 IP 限制。
function openFwManage(port){
  const fw = sysState.firewall || {};
  const p = (fw.allowed || []).find(x => x.port === port);
  if(!p){ toast('找不到端口 ' + port, true); return; }
  fwmPort = port;
  const cdn = fw.cdn || {};
  const cur = fwIPModeText(p);
  const curIP = p.tcp ? (p.tcp_ip || {}) : (p.udp_ip || {});
  const closeBtns = [];
  // v1.5.23：TCP 和 UDP 都放行时再给一个“关闭放行”按钮，点一次同时关两个；
  // 只开一个协议时保持原来的单个按钮，不多余显示。后端 close 已支持 proto 'both'。
  if(p.tcp && p.udp) closeBtns.push('<button class="danger" id="fwmCloseBoth">关闭放行</button>');
  if(p.tcp) closeBtns.push('<button class="danger" id="fwmCloseTCP">关闭 TCP</button>');
  if(p.udp) closeBtns.push('<button class="danger" id="fwmCloseUDP">关闭 UDP</button>');
  $('#fwmtitle').textContent = '管理端口 ' + port;
  $('#fwmbody').innerHTML = '<div class="sec" style="border-top:0;margin-top:0;padding-top:0">'
    + '<div class="dlist"><div class="drow"><span class="grow">当前状态</span><span>' + esc(cur) + '</span></div></div></div>'
    + (closeBtns.length ? '<div class="sec"><h3>关闭放行</h3><div class="rowbtn">' + closeBtns.join('') + '</div><div class="hintline">关闭后该协议不再放行（规则删除并保存）。</div></div>' : '')
    + '<div class="sec"><h3>允许连接的 IP</h3>'
    + fwAllowFormHTML('fwm', p.tcp && p.udp ? 'both' : (p.tcp ? 'tcp' : 'udp'), curIP.mode || 'none', curIP.mode === 'custom' ? (curIP.detail || '') : '', curIP.mode === 'cdn' ? fwCDNVendorsFromDetail(curIP.detail) : ['cloudflare', 'gcore', 'aws'])
    + '<div class="rowbtn"><button class="primary" id="fwmSave">保存 IP 限制</button><span class="spacer"></span>'
    + fwBothCheckboxHTML(p) + '</div>'
    + fwBothHintHTML(p) + '</div>'
    + '<div id="fwmProvWrap">' + fwProvSectionHTML(port) + '</div>';
  fwBindIPModeForm('fwm');
  fwSetCDNWarn('fwm', cdn);
  bindFwProvOpen(port);
  // 标题栏右侧「日志」：这个已放行端口的连接日志（#connlogbox 叠在 #fwmanage 上）。
  if($('#fwmLogOpen')) $('#fwmLogOpen').onclick = () => openConnLog({kind: 'port', port});
  const closeOne = async (proto, btn) => {
    if(!(await confirmBox('关闭端口 ' + port + ' 的 ' + proto.toUpperCase() + ' 放行？'))) return;
    const d = await withBusy(btn, () => postJSON('/api/firewall', {action: 'close', port, proto}));
    if(d.error) return toast(d.error, true);
    toast('已关闭 ' + port + '/' + proto);
    closeModal('fwmanage');
    loadSystem();
  };
  if($('#fwmCloseTCP')) $('#fwmCloseTCP').onclick = e => closeOne('tcp', (e && e.currentTarget));
  if($('#fwmCloseUDP')) $('#fwmCloseUDP').onclick = e => closeOne('udp', (e && e.currentTarget));
  if($('#fwmCloseBoth')) $('#fwmCloseBoth').onclick = async e => {
    if(!(await confirmBox('关闭端口 ' + port + ' 的 TCP 和 UDP 放行？'))) return;
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/firewall', {action: 'close', port, proto: 'both'}));
    if(d.error) return toast(d.error, true);
    toast('已关闭 ' + port + '/TCP+UDP');
    closeModal('fwmanage');
    loadSystem();
  };
  // 组合方式开关：默认开启 = 两个都满足（与）；关闭 = 满足一个（或）。
  // 同时启用特定 IP 与地区限制时禁用（后端也强制或模式）；切换立即生效，
  // 不等保存 IP 限制；失败拨回原位。
  const bindFwBoth = () => {
    const box = $('#fwmBoth');
    if(!box) return;
    box.onchange = async e => {
      const el = (e && e.currentTarget) || box;
      const cur = fwAllowedEntry(port) || p;
      if(fwCombineLocked(cur)){
        el.checked = false;
        el.disabled = true;
        return toast(fwBothLockHint(), true);
      }
      const both = !!el.checked;
      el.disabled = true;
      const d = await postJSON('/api/firewall', {action: 'setcombine', port, both});
      el.disabled = false;
      if(d.error){ el.checked = !both; return toast(d.error, true); }
      p.limit_or = !both;
      toast(both ? '已设为两个都满足才放行' : '已设为满足一个就放行');
      if(d.warning) toast(d.warning, true);
      renderFwProvSection(port);
    };
  };
  bindFwBoth();
  $('#fwmSave').onclick = async e => {
    const f = fwReadIPModeForm('fwm');
    // v1.5.23：选“特定 IP”却一个 IP 都不填等于放行全网，前端先拦住。
    if(f.ipMode === 'custom' && !f.ips) return toast('“特定 IP”请至少填一个 IP，留空等于放行全网；不限制请改回“放行全部”', true);
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/firewall', {action: 'setip', port, proto: f.proto, ip_mode: f.ipMode, ips: f.ips, cdn: f.cdn}));
    if(d.error) return toast(d.error, true);
    toast('已保存端口 ' + port + ' 的 IP 限制' + fwCDNSyncText(d));
    if(d.warning) toast(d.warning);
    closeModal('fwmanage');
    loadSystem();
  };
  openModal('fwmanage');
}

// 放行端口弹窗（v1.7.4）：列表与「放行设置」分成两个视图，共用一个弹窗。
// 顶部标题「放行端口」本身就是按钮——列表视图点它进放行设置，设置视图点它回列表；
// 列表里每行的「放行」会填好端口与协议后直接进放行设置，不再把表单堆在列表下面。
var fwaData = null;
var fwaView = 'list';

async function openFwAllow(){
  fwaData = null;
  fwaView = 'list';
  $('#fwatitle').textContent = '放行端口';
  $('#fwabody').innerHTML = '<div class="hintline">正在读取监听端口…</div>';
  openModal('fwalllow');
  const d = await postJSON('/api/firewall', {action: 'listening'});
  if(d.error){ $('#fwabody').innerHTML = '<div class="errline">' + esc(d.error) + '</div>'; return; }
  renderFwAllow(d);
}

function renderFwAllow(d){
  if(d) fwaData = d;
  renderFwAllowView(fwaView);
}

// 顶部按钮跟着视图变：列表 = 主按钮「放行端口」，设置 = 普通按钮「返回列表」。
function fwAllowTitle(view){
  const b = $('#fwatitle');
  if(!b) return;
  b.textContent = view === 'form' ? '返回列表' : '放行端口';
  b.title = view === 'form' ? '回到未放行端口列表' : '打开放行设置';
  if(b.classList) b.classList.toggle('primary', view !== 'form');
  b.dataset.fwaview = view === 'form' ? 'list' : 'form';
}

function renderFwAllowView(view, prefill){
  fwaView = view === 'form' ? 'form' : 'list';
  fwAllowTitle(fwaView);
  if(fwaView === 'form') renderFwAllowForm(prefill); else renderFwAllowList();
}

// 列表视图：监听中未放行的端口。
function renderFwAllowList(){
  const d = fwaData || {};
  const list = d.listening || [];
  const rows = list.map(p => {
    const protos = [];
    if(p.tcp) protos.push('TCP');
    if(p.udp) protos.push('UDP');
    const src = p.source === 'ss' ? '监听中' : p.source === 'sing-box' ? '入站' : '监听中+入站';
    return '<div class="drow"><span class="grow">:' + p.port + ' <span class="dim">' + protos.join('+') + (p.tag ? ' · ' + esc(p.tag) : '') + ' · ' + src + (p.process ? ' · ' + esc(p.process) : '') + '</span></span>'
      + '<button data-fwallow="' + p.port + '" data-proto="' + protos.join(',').toLowerCase() + '">放行</button></div>';
  }).join('');
  $('#fwabody').innerHTML = '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>监听中未放行的端口</h3>'
    + (d.ss_ok === false ? '<div class="hintline">读不到 ss，只列出 sing-box 入站端口。</div>' : '')
    + '<div class="dlist">' + (rows || '<div class="hintline">没有监听中未放行的端口</div>') + '</div></div>';
  dselSyncAll($('#fwabody'));
}

// 放行设置视图：端口 + 协议 + IP 限制 + 确认放行。
// 从行内「放行」进来时端口和协议已经填好；CDN 集合状态沿用列表那次请求的结果。
function renderFwAllowForm(prefill){
  const cdn = (fwaData && fwaData.cdn) || {};
  const port = prefill && prefill.port ? String(prefill.port) : '';
  const proto = prefill && prefill.proto ? prefill.proto : 'both';
  $('#fwabody').innerHTML = '<div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>放行设置</h3>'
    + '<div class="row2"><label class="field"><span>端口</span><input id="fwaPort" type="number" min="1" max="65535" placeholder="例如 443" value="' + esc(port) + '"></label></div>'
    + fwAllowFormHTML('fwa', proto, 'none', '', ['cloudflare', 'gcore', 'aws'])
    + '<div class="rowbtn"><button id="fwaBack">返回端口列表</button><button class="primary" id="fwaGo">确认放行</button></div></div>';
  // v1.5.23：放行弹窗是先开后填，里面的协议/IP 模式两个 select 不能只靠
  // MutationObserver 异步补——这里同步增强，点开就是深色 dsel 菜单。
  dselSyncAll($('#fwabody'));
  fwBindIPModeForm('fwa');
  fwSetCDNWarn('fwa', cdn);
  $('#fwaBack').onclick = () => renderFwAllowView('list');
  $('#fwaGo').onclick = async e => {
    const port = parseInt((($('#fwaPort').value || '') + '').trim(), 10);
    if(!port || port < 1 || port > 65535) return toast('端口无效（1-65535）', true);
    const f = fwReadIPModeForm('fwa');
    // v1.5.23：选“特定 IP”却一个 IP 都不填等于放行全网，前端先拦住。
    if(f.ipMode === 'custom' && !f.ips) return toast('“特定 IP”请至少填一个 IP，留空等于放行全网；不限制请改回“放行全部”', true);
    const r = await withBusy((e && e.currentTarget), () => postJSON('/api/firewall', {action: 'allow', port, proto: f.proto, ip_mode: f.ipMode, ips: f.ips, cdn: f.cdn}));
    if(r.error) return toast(r.error, true);
    toast('已放行端口 ' + port + fwCDNSyncText(r));
    const d2 = await postJSON('/api/firewall', {action: 'listening'});
    fwaView = 'list';
    if(!d2.error) renderFwAllow(d2); else renderFwAllowView('list');
    loadSystem();
  };
}

// 放行弹窗里的两处点击：顶部「放行端口」/「返回列表」切视图；行内「放行」填好端口/协议直接进设置。
document.addEventListener('click', e => {
  const v = e.target.closest('[data-fwaview]');
  if(v){ renderFwAllowView(v.dataset.fwaview); return; }
  const b = e.target.closest('[data-fwallow]');
  if(!b) return;
  const protos = (b.dataset.proto || 'tcp,udp').split(',').filter(Boolean);
  renderFwAllowView('form', {port: b.dataset.fwallow, proto: protos.length === 2 ? 'both' : (protos[0] || 'both')});
});

// 已放行端口卡片里的“管理”按钮。
document.addEventListener('click', e => {
  const btn = e.target.closest('[data-fwmanage]');
  if(!btn) return;
  openFwManage(parseInt(btn.dataset.fwmanage, 10));
});


// ================= WARP 节点（v1.7.29） =================
// 面板向 Cloudflare 注册 WARP 身份（WireGuard / MASQUE），生成链接导入客户端。

var warpState = [];
var wmId = '';             // 当前打开的 WARP 管理弹窗对应的节点 id
var wmGen = 0;             // 管理弹窗代次：每次打开 +1，异步结果对不上就丢弃
var wmProbeOpen = false;   // 管理弹窗内测速结果区是否展开
var wmProbeHint = '';
var wmProbeItems = [];     // 测速候选：[{ep, label}]
var wmProbeId = '';        // 测速候选属于哪个节点（防串节点点选）
var wmEndpointRendered = null; // endpoint 输入框上次渲染的值（判断用户改过没）
var wmEndpointForce = false;   // 下次渲染强制同步 endpoint 输入框（打开弹窗/保存成功）

// 弹窗级 busy 锁：管理 / ZeroTrust / 生成三个弹窗任一操作进行中，
// 弹窗内动作按钮禁用（关闭按钮与只读导出除外：复制链接/Throne/
// JSON/二维码 busy 时也放行），处理函数入口也查锁，动态重渲染出
// 的按钮同样拦得住。管理弹窗按节点记 busy：旧节点操作进行中关掉
// 换新节点，新节点按钮不被全锁、可正常操作；旧结果靠代次校验丢弃。
var warpBusyModals = {};
var warpManageBusyIDs = {}; // 管理弹窗正在操作的节点 id 集合
const WARP_READONLY_ACTS = ['link', 'qr', 'throne', 'json', 'sub', 'epcountry', 'probeclose'];
function warpManageBusyFor(id){ return !!(id && warpManageBusyIDs[id]); }
function warpModalSetBusy(id, on){
  if(id !== 'warpmanage') warpBusyModals[id] = !!on;
  // 管理弹窗只在当前查看的节点正忙时才禁用按钮，换节点自动放行。
  const effective = id === 'warpmanage' ? (on && warpManageBusyFor(wmId)) : on;
  const m = $('#' + id);
  if(!m || !m.querySelectorAll) return;
  const btns = m.querySelectorAll('button');
  for(let i = 0; i < btns.length; i++){
    const b = btns[i];
    if(b.dataset && b.dataset.close) continue; // 关闭按钮不锁
    if(b.dataset && WARP_READONLY_ACTS.includes(b.dataset.wmact)) continue; // 只读导出不锁
    if(effective){
      if(!b.disabled && b.dataset) b.dataset.warpBusyDisabled = '1';
      b.disabled = true;
    }else if(b.dataset && b.dataset.warpBusyDisabled){
      delete b.dataset.warpBusyDisabled;
      b.disabled = false;
    }
  }
}
async function warpWithModalBusy(ids, btn, fn){
  const list = Array.isArray(ids) ? ids : [ids];
  const manageOwner = list.includes('warpmanage') ? wmId : '';
  if(list.some(id => id === 'warpmanage'
      ? warpManageBusyFor(manageOwner) : warpBusyModals[id])) return null;
  list.forEach(id => {
    if(id === 'warpmanage'){
      if(manageOwner) warpManageBusyIDs[manageOwner] = true;
      warpBusyModals.warpmanage = Object.keys(warpManageBusyIDs).length > 0;
      warpModalSetBusy(id, true);
    }else warpModalSetBusy(id, true);
  });
  try{ return await withBusy(btn, fn); }
  finally{
    list.forEach(id => {
      if(id === 'warpmanage'){
        if(manageOwner) delete warpManageBusyIDs[manageOwner];
        warpBusyModals.warpmanage = Object.keys(warpManageBusyIDs).length > 0;
        warpModalSetBusy(id, warpManageBusyFor(wmId));
      }else warpModalSetBusy(id, false);
    });
  }
}

// 落盘失败+注销失败时后端把未保存节点（含链接）带回：弹窗显示
// 截断预览 + 复制按钮（完整内容只进剪贴板，不全量渲染长链接），
// 文案与行为一致。返回 true 表示已处理。
function warpShowUnsavedNode(d){
  const n = d && d.node;
  if(!n || !n.link) return false;
  const parts = [['链接', n.link]];
  if(n.throne) parts.push(['Throne 链接', n.throne]);
  if(n.json) parts.push(['JSON', n.json]);
  if($('#logtitle')) $('#logtitle').textContent = '身份未保存，请手动保存链接';
  if($('#logtext')) $('#logtext').value = (d.error || '保存失败') + '\n\n'
    + parts.map(([k, v]) => k + '预览：' + warpLinkPreview(v)).join('\n')
    + '\n\n点「复制」复制完整内容，关掉弹窗前请先保存。';
  if($('#logcopy')) $('#logcopy').onclick = () =>
    copy(parts.map(([k, v]) => k + '：' + v).join('\n'), '已复制未保存身份');
  openModal('logbox');
  toast(d.error || '保存失败，链接未保存', true);
  return true;
}

// 关弹窗清掉 license / token / secret 输入残留，不留在 DOM 里。
function warpClearSecrets(id){
  const clear = sel => { const el = $(sel); if(el) el.value = ''; };
  if(id === 'warpbox') clear('#warpLicense');
  else if(id === 'warpztbox'){ clear('#warpZTToken'); clear('#warpZTClientSecret'); }
  else if(id === 'warpmanage') clear('#wmLicense');
}
document.addEventListener('click', e => {
  const c = e.target && e.target.closest && e.target.closest('[data-close]');
  if(c && c.dataset) warpClearSecrets(c.dataset.close);
});
// 捕获阶段跑在 app.js 的 Esc 处理之前：那时弹窗还开着、确认窗状态还没被改。
document.addEventListener('keydown', e => {
  if(e.key !== 'Escape') return;
  // Esc 只收下拉菜单/取消确认窗时弹窗还开着，不清输入（与 app.js 的 Esc 口径一致）。
  if(typeof dselMenu !== 'undefined' && dselMenu) return;
  const cb = $('#confirmbox'), pb = $('#promptbox');
  if(cb && cb.classList && cb.classList.contains('open')) return;
  if(pb && pb.classList && pb.classList.contains('open')) return;
  ['warpbox', 'warpztbox', 'warpmanage'].forEach(id => {
    const m = $('#' + id);
    if(m && m.classList && m.classList.contains('open')) warpClearSecrets(id);
  });
}, true);

async function loadWarp(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/warp');
    if(srvStale(gen)) return;
    if(d.error){ warpFailed(d.error, quiet); return; }
    srvData.warp = srvCur;
    renderWarp(d.nodes || []);
  }catch(e){ warpFailed(String((e && e.message) || e), quiet); }
}

function warpFailed(msg, quiet){
  if(!quiet) toast(msg || '读取 WARP 节点失败', true);
  if(srvData.warp !== SRV_STALE) return;
  srvData.warp = srvCur;
  srvPaneMsg('warpnodes', '读取失败：' + (msg || '读取 WARP 节点失败'));
  if($('#wcount')) $('#wcount').textContent = '';
}

function renderWarp(nodes){
  warpState = nodes;
  const box = $('#warpnodes');
  if(!box) return;
  $('#wcount').textContent = nodes.length + ' 个';
  box.innerHTML = nodes.length ? nodes.map(warpCardHTML).join('')
    : '<div class="empty small">还没有 WARP 节点</div>';
  // 管理弹窗开着时跟着刷新；节点被删没了就关掉弹窗
  if(!wmId) return;
  const mgr = $('#warpmanage');
  if(mgr && mgr.classList && mgr.classList.contains('open')){
    if(!warpState.find(x => x.id === wmId)){
      closeModal('warpmanage');
      warpClearSecrets('warpmanage');
      wmId = '';
      return;
    }
    renderWarpManage();
  }
}

// ---- Tsubasa 单节点（外部服务程序 fanout-tsubasa，最多一个）----
// 添加极简：栏里只有一个端口输入 + 添加按钮，点后后端自动下载官方程序、
// 生成密码与链接。不进订阅，链接手动导入 Throne-tsubasa / TsuXray。
// 子机切换照 WARP 栏：srvData.tsubasa / srvStale 防串台，请求带
// X-Fanout-Server 由主面板转给子机，每台 VPS 各自一个。
var tsubasaState = null; // {node: {...}|null, orphan: bool}

async function loadTsubasa(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/tsubasa');
    if(srvStale(gen)) return;
    srvData.tsubasa = srvCur;
    renderTsubasa(d);
    if(d.error && !quiet) toast(d.error, true);
  }catch(e){ tsubasaFailed(String((e && e.message) || e), quiet); }
}

function tsubasaFailed(msg, quiet){
  if(!quiet) toast(msg || '读取 Tsubasa 节点失败', true);
  if(srvData.tsubasa !== SRV_STALE) return;
  srvData.tsubasa = srvCur;
  srvPaneMsg('tsubasanode', '读取失败：' + (msg || '读取 Tsubasa 节点失败'));
  if($('#tcount')) $('#tcount').textContent = '';
}

function tsubasaCardHTML(n){
  const ports = 'UDP ' + n.port + '-' + n.port_end + (n.tcp_listen ? ' · TCP ' + n.port : '');
  // 卡片不显示节点连接串/链接预览（huang 2026-12-30），链接只走「链接」弹窗；
  // 读不到公网 IP 时保留一句提示，免得点链接弹窗才发现是空的。
  const linkLine = n.link ? '' : '<div class="sub">读不到公网 IP，链接生成不了</div>';
  // 旧版程序（如 313.43）：提示有新版，点版本号按钮直接更新（节点不变）。
  // 老版子机不返 outdated/latest_version，不显示这行。
  const oldLine = n.outdated
    ? '<div class="sub">运行的是旧版 v' + esc(n.version || '') + '，最新 v' + esc(n.latest_version || '')
      + '（官方安全修复）：点版本号按钮更新，节点端口/密码/链接不变</div>'
    : '';
  // 卡片三行（对齐 vless/WARP 卡片）：标题+状态+更新按钮 / 元信息 / 操作按钮。
  // 按钮不进标题行，窄屏标题不会被挤成竖排（huang 2026-12-30 截图）。
  return '<div class="card lcard tsubasacard">'
    + '<div class="top"><span class="name">tsubasa</span>'
    + tag(n.active ? 'ok' : 'bad', n.active ? '运行中' : '已停止')
    // 版本号就是更新按钮（huang 2026-12-30）：点击查官方最新版，
    // 有更新直接更新（节点端口/密码/链接不变），已是最新只提示。
    + '<button type="button" class="tsubasaupd" data-tact="update" title="检查更新：有新版直接更新，节点端口/密码/链接不变">v'
    + esc(n.version || '') + ' 更新</button>'
    + '</div>'
    + '<div class="sub">' + esc(ports) + (n.created_at ? ' · ' + esc(n.created_at) : '') + '</div>'
    + oldLine
    + linkLine
    + '<div class="tsubasaacts">'
    + '<button type="button" data-tact="link">链接</button>'
    + '<button type="button" data-tact="restart">重启</button>'
    + '<button type="button" data-tact="log">日志</button>'
    + '<button type="button" class="danger" data-tact="delete">删除</button>'
    + '</div>'
    + '</div>';
}

function renderTsubasa(d){
  tsubasaState = d || {node: null};
  const box = $('#tsubasanode');
  if(!box) return;
  const n = tsubasaState.node;
  if($('#tcount')) $('#tcount').textContent = n ? '1 个' : '';
  // 单节点：已有节点（或残留待清理）时藏起端口输入+添加，先删再加。
  const wrap = $('#tsubasaAddWrap');
  if(wrap) wrap.hidden = !!(n || tsubasaState.orphan);
  if(n){ box.innerHTML = tsubasaCardHTML(n); return; }
  if(tsubasaState.orphan){
    box.innerHTML = '<div class="card lcard tsubasacard"><div class="top">'
      + '<span class="name">tsubasa 残留</span>' + tag('bad', '无状态记录') + '</div>'
      + '<div class="sub">服务单元或目录还在，先删干净再添加</div>'
      + '<div class="tsubasaacts"><button type="button" class="danger" data-tact="delete">删除清理</button></div></div>';
    return;
  }
  box.innerHTML = '<div class="empty small">还没有 Tsubasa 节点</div>';
}

document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-tact]');
  if(!btn) return;
  const act = btn.dataset.tact;
  const gen = srvGen;
  if(act === 'link'){
    // 链接弹窗列 IPv4 / IPv6 两条（缺哪族不显示哪条），复用节点
    // 分享链接弹窗与链接卡（截断预览 + 各自复制/二维码）。
    const n = (tsubasaState && tsubasaState.node) || {};
    // 老版子机只有 link 没有 link_ipv4/6：退回单条卡，不给空弹窗。
    const cards = (n.link_ipv4 ? linkCardHTML(n.link_ipv4, 'IPv4') : '')
      + (n.link_ipv6 ? linkCardHTML(n.link_ipv6, 'IPv6') : '')
      || (n.link ? linkCardHTML(n.link, '') : '');
    $('#lktitle').textContent = '分享链接 · tsubasa';
    $('#lkbody').innerHTML = cards
      || '<div class="empty small">读不到公网 IP，链接生成不了</div>';
    openModal('linkbox');
    return;
  }
  if(act === 'log'){
    $('#logtitle').textContent = '日志 · tsubasa';
    $('#logtext').value = '读取中…';
    openModal('logbox');
    const d = await api('/api/tsubasa/log').catch(err => ({error: String((err && err.message) || err)}));
    if(srvStale(gen)) return;
    $('#logtext').value = d.log || d.error || '（空）';
    $('#logcopy').onclick = () => copy($('#logtext').value);
    return;
  }
  if(act === 'update'){
    const d = await withBusy(btn, () => postJSON('/api/tsubasa/update', {}));
    if(srvStale(gen)) return;
    if(d.node) renderTsubasa({node: d.node});
    if(d.error) return toast(d.error, true);
    if(d.updated) toast('Tsubasa 已更新到 v' + (d.latest || '') + '，节点端口/密码/链接不变');
    else toast('已是最新版 v' + (d.latest || ''));
    return;
  }
  if(act === 'restart'){
    const d = await withBusy(btn, () => postJSON('/api/tsubasa/restart', {}));
    if(srvStale(gen)) return;
    if(d.error) return toast(d.error, true);
    toast('Tsubasa 已重启');
    if(d.node) renderTsubasa({node: d.node});
    else loadTsubasa(true);
    return;
  }
  if(act === 'delete'){
    if(!(await confirmBox('删除 Tsubasa 节点？配置、程序、端口放行一起删干净，面板装的 chrony 一起卸载，链接立即失效。'))) return;
    if(srvStale(gen)) return;
    const d = await withBusy(btn, () => postJSON('/api/tsubasa/delete', {}));
    if(srvStale(gen)) return;
    if(d.error && !d.cleaned) return toast(d.error, true);
    toast(d.error || 'Tsubasa 节点已删除干净', !!d.error);
    loadTsubasa(true);
  }
});

// WARP 订阅小窗（v1.7.87）：顶部「VPN Gate / WARP端点」两组独立订阅切换，
// 每组单页完成——开关、域名、状态与链接、用法说明。不再勾选面板节点或地区，
// 固定包含 WARP 直连 + 全部 VPN Gate 出口 / 当前节点对应端点池。
// v1.7.88：去掉「前置 / 直连用的 WARP 身份」下拉，从哪个 WARP 节点点进来
// 就用那个节点（warpSubWarpID），状态 GET 带 warp_id 只读预览端点池，开启/
// 保存/刷新/重置时把 warp_id 一并写入绑定。
var warpSubData = null;
var warpSubTab = 'vpngate';
var warpSubReqSeq = 0;
var warpSubWarpID = ''; 

function warpSubKind(){ return warpSubTab === 'endpoints' ? 'endpoints' : 'vpngate'; }
function warpSubTabLabel(kind){ return kind === 'endpoints' ? 'WARP端点' : 'VPN Gate'; }
function warpSubNoteText(kind){
  if(kind === 'endpoints')
    return '包含 WARP直连 节点、官方端点展开和当前 WARP 身份对应的端点池：普通 WARP 身份只加入官方入口（WG 网段×端口 64 条 / MASQUE H2+H3 42 条，同一身份复制换接入点）和 WARP IPv6 / WARP IPv4 两组端点池，ZeroTrust 身份只加入 ZeroTrust IPv6 / ZeroTrust IPv4 两组端点池（不加官方入口）（IPv6 + IPv4，按地址去重，两种端点不混用）。一般无需设置「前置代理」，除非想让端点经 WARP直连 链式出去。';
  return '手机 → WARP直连 → VPN Gate 出口 → 网站（服务器不开启出口隧道）。Throne 中把该订阅分组的「前置代理」设为订阅里的 WARP直连 节点；不设前置代理，出口是直连的。';
}
function warpSubCurrentID(){
  if(typeof warpSubWarpID !== 'undefined' && warpSubWarpID) return String(warpSubWarpID);
  if(typeof wmId !== 'undefined' && wmId) return String(wmId);
  return '';
}
function applyWarpSubTabUI(){
  const kind = warpSubKind();
  const v = $('#warpSubTabVPNGate'), e = $('#warpSubTabEndpoints');
  if(v) v.classList.toggle('on', kind === 'vpngate');
  if(e) e.classList.toggle('on', kind === 'endpoints');
  const ref = $('#warpSubRefresh');
  if(ref) ref.textContent = kind === 'endpoints' ? '刷新端点' : '刷新出口';
  const note = $('#warpSubNote');
  if(note) note.textContent = warpSubNoteText(kind);
}
async function loadWarpSubKind(kind){
  kind = kind === 'endpoints' ? 'endpoints' : 'vpngate';
  const seq = ++warpSubReqSeq;
  let url = '/api/warp/vpngate-sub?kind=' + encodeURIComponent(kind);
  const wid = warpSubCurrentID();
  if(wid) url += '&warp_id=' + encodeURIComponent(wid);
  const d = await api(url);
  if(seq !== warpSubReqSeq) return null; // 快速切换时丢弃过期响应
  if(d && d.error) return d;
  if(!d.kind) d.kind = kind;
  renderWarpSub(d);
  return d;
}
async function openWarpSub(id){
  if(id !== undefined) warpSubWarpID = String(id || '');
  openModal('warpsubbox');
  applyWarpSubTabUI();
  const d = await loadWarpSubKind(warpSubTab);
  if(d && d.error) return toast(d.error, true);
  return d;
}
async function switchWarpSubTab(kind){
  kind = kind === 'endpoints' ? 'endpoints' : 'vpngate';
  if(kind === warpSubTab && warpSubData && warpSubData.kind === kind) return warpSubData;
  warpSubTab = kind;
  applyWarpSubTabUI();
  const st = $('#warpSubStatus');
  if(st) st.textContent = '读取中…';
  const d = await loadWarpSubKind(kind);
  if(d && d.error) toast(d.error, true);
  return d;
}
function updateWarpSubDomainHint(){
  const sel = $('#warpSubDomain');
  const hint = $('#warpSubDomainHint');
  if(!hint) return;
  const domain = sel ? (sel.value || '') : '';
  const infos = (warpSubData && warpSubData.domain_info) || [];
  const info = infos.find(it => it && it.domain === domain);
  if(!domain){
    hint.hidden = true;
    hint.textContent = '';
    hint.className = 'hintline';
    return;
  }
  hint.hidden = false;
  // 下拉选了与已保存域名不同的值时注明未保存，避免以为选完链接就换域名了
  // （开启订阅会带上所选域名一并保存，单独改下拉则要点「保存」）。
  const unsaved = domain !== ((warpSubData && warpSubData.domain) || '')
    ? '未保存：点「保存」后订阅链接才换到这个域名。' : '';
  if(!info){
    hint.textContent = '保存时按该域名当前状态自动处理 Nginx。' + unsaved;
    hint.className = 'hintline';
    return;
  }
  hint.textContent = (info.note || info.label || '') + unsaved;
  hint.className = 'hintline' + (info.status === 'no_cert' ? ' bad' : '');
}
function renderWarpSub(d){
  if(d && d.kind) warpSubTab = d.kind === 'endpoints' ? 'endpoints' : 'vpngate';
  warpSubData = d;
  applyWarpSubTabUI();
  const kind = warpSubKind();
  const wn = $('#warpSubWarpName');
  if(wn){
    if(d.has_warp && d.warp_name){
      const zt = d.warp_zerotrust !== undefined ? !!d.warp_zerotrust
        : !!(warpState.find(x => x.id === (d.warp_id || warpSubCurrentID())) || {}).zerotrust;
      wn.textContent = '当前节点：' + d.warp_name + '（' + (zt ? 'ZeroTrust' : '普通 WARP') + '）';
    }else if(d.warp_error){
      wn.textContent = '当前节点：WARP 身份文件读不了';
    }else{
      wn.textContent = '当前节点：还没有 WARP 节点';
    }
  }
  const domSel = $('#warpSubDomain');
  if(domSel){
    const domains = d.domains && d.domains.length ? d.domains : [d.domain || ''];
    const infos = d.domain_info || [];
    domSel.innerHTML = domains.map(x => {
      const inf = infos.find(it => it && it.domain === x);
      const text = x ? x + (inf && inf.label ? '（' + inf.label + '）' : '') : '（当前面板地址）';
      return '<option value="' + esc(x) + '">' + esc(text) + '</option>';
    }).join('');
    domSel.value = d.domain || domains[0] || '';
  }
  updateWarpSubDomainHint();
  const en = $('#warpSubEnabled');
  if(en){ en.checked = !!d.enabled; en.disabled = !d.has_warp; }
  const hasToken = d.has_token !== undefined ? !!d.has_token : !!d.url;
  const urlEl = $('#warpSubURL');
  if(urlEl){
    urlEl.value = (d.has_warp && hasToken) ? (d.url || '') : '';
    urlEl.placeholder = '开启订阅后自动生成链接';
  }
  const copyBtn = $('#warpSubCopy');
  if(copyBtn) copyBtn.disabled = !d.has_warp || !hasToken;
  const resetBtn = $('#warpSubReset');
  if(resetBtn) resetBtn.disabled = !hasToken;
  const delBtn = $('#warpSubDelete');
  if(delBtn) delBtn.disabled = !(d.can_delete !== undefined ? !!d.can_delete : (hasToken || !!d.enabled));
  const st = $('#warpSubStatus');
  if(st){
    if(d.warp_error){
      st.textContent = 'WARP 身份文件损坏/读不了：' + d.warp_error;
    }else if(!d.has_warp){
      st.textContent = '还没有 WARP 节点：先生成一个 WARP 节点，再回来复制订阅。';
    }else{
      let s;
      if(kind === 'endpoints'){
        const pool = d.endpoint_pool_label || ((d.endpoint_pool === 'zerotrust' || d.endpoint_zt) ? 'ZeroTrust 端点' : '普通 WARP 端点');
        const official = d.official_endpoints || 0;
        const poolCount = d.pool_endpoints !== undefined ? d.pool_endpoints : Math.max(0, (d.endpoints || 0) - official);
        s = pool + ' ' + (d.endpoints || 0) + ' 条（' + (official ? '官方入口 ' + official + ' + ' : '') + '端点池 ' + poolCount + '，IPv6 + IPv4，已去重）';
      }else{
        s = '出口 ' + (d.exits || 0) + ' 条（' + (d.countries || 0) + ' 个国家/地区）';
        if(d.skipped) s += '，跳过坏配置 ' + d.skipped + ' 条';
      }
      if(!hasToken && !d.enabled){
        s += '；未开启：勾选「开启订阅」后生成链接';
      }else if(!d.enabled){
        s += '；订阅已关闭：链接请求会被拒绝，重新开启后恢复原链接';
      }else if(kind === 'endpoints'){
        s += d.fetched_at ? '；上次更新 ' + d.fetched_at.replace('T', ' ').slice(0, 19)
          : '；当前为内置快照（点「刷新端点」拉取最新）';
        if(d.sub_bytes) s += '；订阅大小约 ' + Math.round(d.sub_bytes / 1024) + ' KB';
        if(d.last_error) s += '；上次刷新失败（用旧缓存）：' + d.last_error;
      }else{
        s += d.fetched_at ? '；上次拉取 ' + d.fetched_at.replace('T', ' ').slice(0, 19)
          : '；还没拉过，Throne 第一次更新订阅时自动拉取';
        if(d.sub_bytes) s += '；订阅大小约 ' + Math.round(d.sub_bytes / 1024) + ' KB';
        if(d.last_error) s += '；上次拉取失败（用旧缓存）：' + d.last_error;
      }
      st.textContent = s;
    }
  }
}
async function warpSubSave(){
  const domainEl = $('#warpSubDomain');
  const body = {
    kind: warpSubKind(),
    warp_id: warpSubCurrentID(),
    domain: domainEl ? domainEl.value : '',
  };
  const d = await postJSON('/api/warp/vpngate-sub/config', body);
  if(d.error){ toast(d.error, true); return null; }
  return d;
}

// 类型标签 + 套餐标签（列表卡片和管理弹窗共用）。
function warpTagsHTML(n){
  const masque = n.type === 'masque';
  const acct = n.account_type === 'unlimited' ? tag('ok', 'WARP+')
    : n.has_license ? tag('acc', '已绑 license') : tag('', '免费版');
  const zt = n.zerotrust ? '<span class="badge acc ztbadge"' + (n.team ? ' title="' + esc(n.team) + '"' : '')
    + '>ZeroTrust' + (n.team ? ' · ' + esc(n.team) : '') + '</span>' : '';
  return '<span class="badge acc">' + (masque ? 'MASQUE' : 'WireGuard') + '</span>' + zt + acct;
}

// 长链接只显示截断预览，完整链接只进剪贴板/二维码/管理弹窗。
function warpLinkPreview(l){
  return l && l.length > 96 ? l.slice(0, 96) + '…（共 ' + l.length + ' 字符）' : (l || '');
}

// 列表卡片只留：名称 + 类型/套餐标签 + 二维码/复制/管理 + 一行 endpoint · 创建时间。
// 长链接、操作按钮和测速结果都收进「管理」弹窗（#warpmanage）。
function warpCardHTML(n){
  const masque = n.type === 'masque';
  return '<div class="card lcard warpcard" data-warp="' + esc(n.id) + '" data-link="' + esc(n.link) + '">'
    + '<div class="top"><span class="name">' + esc(n.name) + '</span>'
    + warpTagsHTML(n)
    + '<span class="warpacts">'
    + '<button type="button" class="icon" data-lqr="1" data-qrtitle="'
      + esc(n.name + ' ' + (masque ? 'MASQUE' : 'WireGuard')) + '" title="二维码">' + ICON.qr + '</button>'
    + '<button type="button" class="icon" data-wact="link" title="复制链接">' + ICON.copy + '</button>'
    + '<button type="button" class="warpman" data-wact="manage" title="管理">管理</button>'
    + '</span></div>'
    + '<div class="sub">' + esc(n.endpoint) + ' · ' + esc(n.created_at || '') + '</div>'
    + '</div>';
}

// MASQUE 改 endpoint 的预设（官方 + .2 备用端口 + IPv6），与后端
// warpMasquePresets 一致；点选走 data-wendpoint 的统一应用流程。
var warpMasquePresets = ['162.159.198.2:443', '162.159.198.2:8443',
  '162.159.198.2:4443', '162.159.198.2:8095', '[2606:4700:103::2]:443'];
var warpZTMasquePresets = ['162.159.197.2:443'];

// 第三方端点预设（v1.7.79 起，v1.7.80 双源整合）：masque.pages.dev
// 四份列表 + nat64.net 源头（服务商清单→DNS64 查询反推前缀→自己拼
// 端点）合并去重，后端内置快照 + 可更新缓存，前端打开弹窗时拉
// /api/warp/endpoints，缓存超 24 小时自动更新一次（失败静默用旧数据）。
// IPv6 组是各国公共 NAT64 网关嵌套官方端点，出口大致落在该国；
// ZeroTrust 组需 ZeroTrust 身份，按身份类型启用/禁用。每国一个按钮，
// 点击弹小窗列具体 IP 再选（不要美国1/美国2 编号按钮）。
var warpEpData = null;   // {groups, updated_at, total, builtin, stale, masque_total, nat64_total}
var warpEpBusy = false;
var warpEpLoadError = ''; // 端点加载失败文案（没数据时显示，不一直「加载中…」）

function warpEpGroupHTML(title, key, items, cur, disabled){
  const countries = [];
  const byCountry = {};
  for(const it of (items || [])){
    if(!byCountry[it.country]){ byCountry[it.country] = []; countries.push(it.country); }
    byCountry[it.country].push(it);
  }
  const btns = countries.map(country => {
    const list = byCountry[country];
    const on = !disabled && list.some(it => it.endpoint === cur);
    return '<button type="button"' + (disabled ? ' disabled'
      : ' data-wmact="epcountry" data-epgroup="' + esc(key) + '" data-epcountry="' + esc(country) + '"')
      + ' title="' + list.length + ' 条，点击选择具体 IP"'
      + (on ? ' class="on"' : '') + '>' + esc(country) + '</button>';
  }).join('');
  return '<div class="wmregtitle">' + esc(title) + '（' + (items || []).length + '）</div>'
    + '<div class="wpres">' + (btns || '<span class="dim">暂无</span>') + '</div>';
}

// 点国家按钮弹小窗：逐条列完整 endpoint，当前选中高亮，
// 点某条走 data-wendpoint 统一应用流程并关小窗。
function openWarpEpCountry(key, country){
  const n = warpState.find(x => x.id === wmId) || {};
  const items = ((warpEpData && warpEpData.groups && warpEpData.groups[key]) || [])
    .filter(it => it.country === country);
  if(!items.length) return;
  if($('#wepcTitle')) $('#wepcTitle').textContent = country + '端点（' + items.length + ' 条）';
  if($('#wepcList')) $('#wepcList').innerHTML = items.map(it =>
    '<button type="button" data-wendpoint="' + esc(it.endpoint) + '"'
    + (it.endpoint === n.endpoint ? ' class="on"' : '') + '>' + esc(it.endpoint) + '</button>').join('');
  openModal('warpepcountry');
}

function warpEpHTML(cur, zt){
  let meta = warpEpLoadError ? '加载失败：' + warpEpLoadError : '加载中…';
  let groups = '';
  if(warpEpData){
    const when = warpEpData.builtin ? '内置快照'
      : '更新于 ' + new Date(warpEpData.updated_at * 1000).toLocaleString('zh-CN', {hour12: false});
    meta = when + ' · 共 ' + warpEpData.total + ' 条'
      + '（masque ' + (warpEpData.masque_total || 0) + ' · nat64.net ' + (warpEpData.nat64_total || 0) + '）';
    const g = warpEpData.groups || {};
    groups = warpEpGroupHTML('WARP IPv6（NAT64）' + (zt ? '（需普通 WARP 身份）' : ''), 'warp_ipv6', g.warp_ipv6, cur, !!zt)
      + warpEpGroupHTML('WARP IPv4（中继）' + (zt ? '（需普通 WARP 身份）' : ''), 'warp_ipv4', g.warp_ipv4, cur, !!zt)
      + warpEpGroupHTML('ZeroTrust IPv6' + (zt ? '' : '（需 ZeroTrust 身份，面板身份用不了）'), 'zt_ipv6', g.zt_ipv6, cur, !zt)
      + warpEpGroupHTML('ZeroTrust IPv4' + (zt ? '' : '（需 ZeroTrust 身份，面板身份用不了）'), 'zt_ipv4', g.zt_ipv4, cur, !zt);
  }
  return '<div class="wmregion"><div class="wmregtitle">地区出口（第三方端点）'
    + '<button type="button" class="wmepupd" data-wmact="epupdate">更新端点</button>'
    + '<span class="wmepmeta">' + esc(meta) + '</span></div>'
    + '<div class="wmepgroups">' + groups + '</div>'
    + '<div class="wmreghint">第三方网关/中继转发，流量不经你的服务器，但对方能看到你的真实 IP 与流量元数据；IPv6 端点需手机网络支持 IPv6，出口国家大致对应、不保证。点「更新端点」时面板服务器会访问 nat64.net（公共 NAT64 服务商清单，并向各服务商 DNS64 查询前缀）和 masque.pages.dev（端点列表）两个来源，整合去重后使用。</div></div>';
}

async function loadWarpEndpoints(manual){
  if(warpEpBusy) return;
  warpEpBusy = true;
  try{
    if(manual){
      const d = await postJSON('/api/warp/endpoints/update', {});
      if(d.error){
        if(!warpEpData) warpEpLoadError = d.error;
        toast(d.error, true);
        return;
      }
      warpEpData = d;
      warpEpLoadError = '';
      toast('端点已更新，共 ' + d.total + ' 条');
    }else{
      const d = await api('/api/warp/endpoints');
      if(d && !d.error){ warpEpData = d; warpEpLoadError = ''; }
      else if(!warpEpData) warpEpLoadError = (d && d.error) || '读取端点失败';
      if(warpEpData && warpEpData.stale){
        const u = await postJSON('/api/warp/endpoints/update', {});
        if(u && !u.error){ warpEpData = u; warpEpLoadError = ''; } // 自动更新失败保留旧数据
      }
    }
  }catch(e){
    const msg = String((e && e.message) || e);
    if(!warpEpData) warpEpLoadError = msg;
    if(manual) toast('更新端点失败：' + msg, true);
  }finally{
    warpEpBusy = false;
    renderWarpManage();
  }
}

var warpZTReplaceId = '';
var warpZTMode = 'paste';
var warpZTSaved = {saved: false};
var warpZTGen = 0; // ZT 弹窗代次：每次打开 +1，saved 后到/注册完成对不上就丢弃
const WARP_ZT_SECRET_PH = '加密保存在面板';

// 已保存密钥能不能沿用：团队名与客户端 ID 都要和已保存记录对上
// 才算；对不上绝不宣称「留空沿用」，提交时也不带 use_saved_secret，
// 免得把旧团队的密钥发到新团队。
function warpZTSavedMatch(){
  const sv = warpZTSaved || {};
  if(!sv.saved || !sv.has_secret || !sv.team) return false;
  const team = ($('#warpZTTeam') ? $('#warpZTTeam').value : '').trim().toLowerCase();
  const cid = ($('#warpZTClientID') ? $('#warpZTClientID').value : '').trim();
  return team === String(sv.team).trim().toLowerCase() && cid === (sv.client_id || '');
}

// 把已保存的 ZeroTrust 注册信息同步到弹窗：密钥只显示掩码占位符与状态，
// 永远不回填明文；有保存记录时显示「删除已保存信息」按钮。
function applyWarpZTSaved(){
  const sv = warpZTSaved || {};
  const has = !!(sv.saved && sv.has_secret);
  if($('#warpZTClientSecret')) $('#warpZTClientSecret').placeholder = warpZTSavedMatch()
    ? '已保存（' + (sv.secret_hint || '****') + '），留空沿用'
    : has ? '已保存密钥不适用，填客户端密钥'
    : sv.secret_error ? '已保存密钥不可用，重新填写' : WARP_ZT_SECRET_PH;
  // secret_error（保存文件损坏/解密失败）也要显示警告与删除按钮，
  // 不能当「没保存过」。
  const showSaved = !!(sv.saved || sv.secret_error);
  if($('#warpZTSavedBox')) $('#warpZTSavedBox').hidden = !showSaved;
  if($('#warpZTSavedInfo')) $('#warpZTSavedInfo').textContent = sv.secret_error
    ? '已保存信息不可用：' + sv.secret_error
    : sv.saved
    ? '已保存：团队 ' + (sv.team || '—') + (sv.client_id ? ' · 客户端 ID ' + sv.client_id : '')
      + (has ? ' · 密钥 ' + (sv.secret_hint || '已保存') : '')
    : '';
  if($('#warpZTDeleteSaved')) $('#warpZTDeleteSaved').hidden = !showSaved;
}
function setWarpZTMode(mode){
  warpZTMode = mode === 'service' ? 'service' : 'paste';
  const svc = warpZTMode === 'service';
  if($('#warpZTModePaste')) $('#warpZTModePaste').classList.toggle('on', !svc);
  if($('#warpZTModeSvc')) $('#warpZTModeSvc').classList.toggle('on', svc);
  if($('#warpZTPasteWrap')) $('#warpZTPasteWrap').hidden = svc;
  if($('#warpZTSvcWrap')) $('#warpZTSvcWrap').hidden = !svc;
  const pre = warpZTReplaceId
    ? '重新生成 ZeroTrust 身份需要重新验证，不能静默生成；旧身份会先注销作废。<br>' : '';
  if($('#warpZTSteps')) $('#warpZTSteps').innerHTML = pre + (svc
    ? '1. Zero Trust 后台 &gt; 访问控制 &gt; 服务凭据 &gt; 服务令牌，新建一个服务令牌（客户端密钥只显示一次）。<br>'
      + '2. 团队和资源 &gt; 设备 &gt; 设备配置文件 &gt; 管理 页面的「设备注册权限」点「管理」，添加策略：操作选「服务身份验证」、规则类型选「包括」、选择器选「服务令牌」（选「允许」不行），保存后将该策略添加到设备注册权限。<br>'
      + '3. 把团队名、客户端 ID、客户端密钥填到下面点「注册」，不用抢 60 秒登录。设备身份为无用户身份，按用户身份生效的网关策略/日志用不了，只当出口节点没影响。'
    : '1. 填团队名，点「打开登录页」在新标签登录团队（邮箱验证码）。<br>'
      + '2. 登录成功后在成功页右键 → 查看源代码，全选复制，粘贴到下面。令牌 60 秒过期，动作要快。手机上拿不到源码就用「服务令牌」方式。<br>'
      + '3. 点「注册」，面板用它向 Cloudflare 注册一台 MASQUE 设备。');
  if($('#warpZTRisk')) $('#warpZTRisk').textContent = svc
    ? '风险提示：客户端密钥是团队凭证，只用自己的团队；注册成功后默认加密保存在面板服务端、不进日志，可随时点「删除已保存信息」删除。'
    : '风险提示：令牌是登录凭证，只用自己的团队；面板服务器会用它注册一台设备，令牌本身不保存、不进日志；注册信息默认保存在面板服务端（客户端密钥加密落盘），可随时删除。';
}
async function openWarpZT(replaceNode){
  const gen = ++warpZTGen;
  warpZTReplaceId = replaceNode ? replaceNode.id : '';
  if($('#warpZTTeam')) $('#warpZTTeam').value = replaceNode ? (replaceNode.team || '') : '';
  if($('#warpZTToken')) $('#warpZTToken').value = '';
  if($('#warpZTClientID')) $('#warpZTClientID').value = '';
  if($('#warpZTClientSecret')) $('#warpZTClientSecret').value = '';
  if($('#warpZTName')) $('#warpZTName').value = '';
  warpZTSaved = {saved: false};
  applyWarpZTSaved();
  setWarpZTMode(replaceNode && replaceNode.zt_auth === 'service-token' ? 'service' : 'paste');
  openModal('warpztbox');
  // 打开时的初值快照：saved 异步回来时，用户已改过的字段不覆盖。
  const initTeam = $('#warpZTTeam') ? $('#warpZTTeam').value : '';
  const initMode = warpZTMode;
  let sv = null;
  let loadErr = '';
  try{
    const d = await api('/api/warp/zerotrust/saved');
    if(d && d.error) loadErr = d.error;
    else if(d && (d.saved || d.secret_error)) sv = d;
  }catch(e){ loadErr = String((e && e.message) || e); }
  if(gen !== warpZTGen) return; // 弹窗已关掉重开，旧结果丢弃
  if(loadErr) toast('读取已保存信息失败：' + loadErr, true);
  warpZTSaved = sv || {saved: false};
  if(sv){
    const teamEl = $('#warpZTTeam'), cidEl = $('#warpZTClientID');
    if(teamEl && teamEl.value === initTeam && (!replaceNode || !replaceNode.team))
      teamEl.value = sv.team || '';
    // saved 与当前团队对不上时不回填客户端 ID，免得误以为密钥能沿用。
    const effTeam = (teamEl ? teamEl.value : '').trim().toLowerCase();
    if(cidEl && !cidEl.value && sv.team && effTeam === String(sv.team).trim().toLowerCase())
      cidEl.value = sv.client_id || '';
    if(!replaceNode && warpZTMode === initMode)
      setWarpZTMode(sv.mode === 'service' ? 'service' : 'paste');
  }
  applyWarpZTSaved();
}

function openWarpManage(id){
  const n = warpState.find(x => x.id === id);
  if(!n) return;
  wmId = id;
  wmGen++;
  wmProbeOpen = false;
  wmProbeHint = '';
  wmProbeItems = [];
  wmProbeId = '';
  wmEndpointForce = true;
  if($('#wmLicense')) $('#wmLicense').value = '';
  renderWarpManage();
  openModal('warpmanage');
  if(n.type === 'masque') loadWarpEndpoints(false);
}

// 把 wmId 指向的节点同步进 #warpmanage：导出按钮、endpoint 输入框、
// MASQUE 传输/预设、测速结果区都在这里刷新。
function renderWarpManage(){
  const n = wmId ? warpState.find(x => x.id === wmId) : null;
  if(!n) return;
  const masque = n.type === 'masque';
  if($('#wmTitle')) $('#wmTitle').textContent = '管理 WARP 节点';
  if($('#wmName')) $('#wmName').textContent = n.name || '';
  if($('#wmTags')) $('#wmTags').innerHTML = warpTagsHTML(n);
  if($('#wmSub')) $('#wmSub').textContent = (n.endpoint || '') + ' · ' + (n.created_at || '');
  if($('#wmLink')) $('#wmLink').textContent = warpLinkPreview(n.link);
  if($('#wmThroneBtn')) $('#wmThroneBtn').hidden = !n.throne;
  if($('#wmJSONBtn')) $('#wmJSONBtn').hidden = !n.json;
  // 补绑 license 只给普通 WARP 身份，ZeroTrust 身份不显示。
  if($('#wmLicenseWrap')) $('#wmLicenseWrap').hidden = !!n.zerotrust;
  // endpoint 输入框用户改过（与上次渲染值不同）就不重置，异步刷新不覆盖输入。
  const epEl = $('#wmEndpoint');
  if(epEl){
    if(wmEndpointForce || wmEndpointRendered === null || epEl.value === wmEndpointRendered)
      epEl.value = n.endpoint || '';
    wmEndpointRendered = n.endpoint || '';
    wmEndpointForce = false;
  }
  const tw = $('#wmTransportWrap');
  if(tw){
    if(masque){
      const cur = n.transport || 'auto';
      tw.hidden = false;
      tw.innerHTML = '<span class="dim">传输</span><div class="wseg">'
        + [['auto', '自动'], ['h3', 'H3'], ['h2', 'H2']].map(([v, label]) =>
          '<button type="button" data-wmact="transport" data-wtransport="' + v + '"'
          + (v === cur ? ' class="on"' : '') + ' title="传输 ' + label + '">' + label + '</button>').join('')
        + '</div>';
    }else{
      tw.hidden = true;
      tw.innerHTML = '';
    }
  }
  const pw = $('#wmPresets');
  if(pw){
    if(masque){
      pw.hidden = false;
      pw.innerHTML = (n.zerotrust ? warpZTMasquePresets : warpMasquePresets).map(ep =>
        '<button type="button" data-wendpoint="' + esc(ep) + '"'
        + (ep === n.endpoint ? ' class="on"' : '') + '>' + esc(ep) + '</button>').join('')
        + warpEpHTML(n.endpoint, n.zerotrust);
    }else{
      pw.hidden = true;
      pw.innerHTML = '';
    }
  }
  const pr = $('#wmProbe');
  if(pr){
    pr.hidden = !wmProbeOpen;
    if(wmProbeOpen){
      if($('#wmProbeHint')) $('#wmProbeHint').textContent = wmProbeHint;
      if($('#wmProbeList')) $('#wmProbeList').innerHTML = wmProbeItems.map(it =>
        '<button type="button" data-wendpoint="' + esc(it.ep) + '"'
        + (it.ep === n.endpoint ? ' class="on"' : '') + '>' + esc(it.label) + '</button>').join('');
    }else{
      if($('#wmProbeHint')) $('#wmProbeHint').textContent = '';
      if($('#wmProbeList')) $('#wmProbeList').innerHTML = '';
    }
  }
  // 操作进行中重渲染出的新按钮同样禁用（busy 锁是弹窗级的）。
  if(warpBusyModals.warpmanage) warpModalSetBusy('warpmanage', true);
}

// 列表卡片上的操作：复制链接、打开管理弹窗。
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-wact]');
  if(!btn) return;
  const card = btn.closest('[data-warp]');
  if(!card) return;
  const id = card.dataset.warp;
  const n = warpState.find(x => x.id === id) || {};
  const act = btn.dataset.wact;
  if(act === 'link'){
    if(n.link) copy(n.link, '已复制链接');
    return;
  }
  if(act === 'manage') openWarpManage(id);
});

// 管理弹窗内的操作（导出、保存 endpoint、优选测速、收起、传输档、补绑 license、重新生成、删除）。
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-wmact]');
  if(!btn) return;
  const id = wmId;
  const gen = wmGen;
  const n = warpState.find(x => x.id === id) || {};
  const act = btn.dataset.wmact;
  // busy 按节点拦写操作；只读导出（复制/二维码/JSON 等）放行。
  if(warpManageBusyFor(id) && !WARP_READONLY_ACTS.includes(act)) return;
  if(act === 'link' || act === 'throne' || act === 'json'){
    const v = act === 'json' ? n.json : act === 'throne' ? n.throne : n.link;
    if(v) copy(v, act === 'json' ? '已复制 JSON' : act === 'throne' ? '已复制 Throne 链接' : '已复制链接');
    return;
  }
  if(act === 'qr'){
    const title = (n.name || '') + ' ' + (n.type === 'masque' ? 'MASQUE' : 'WireGuard');
    showLinkQR({dataset: {link: n.link || ''}}, title);
    return;
  }
  if(act === 'sub'){
    // 从哪个节点点「订阅链接」就用哪个节点：只读 GET 预览，不在打开时写状态。
    warpSubWarpID = id || '';
    warpSubTab = 'vpngate';
    await openWarpSub(id);
    return;
  }
  if(act === 'epupdate'){
    await warpWithModalBusy('warpmanage', btn, () => loadWarpEndpoints(true));
    return;
  }
  if(act === 'epcountry'){
    openWarpEpCountry(btn.dataset.epgroup, btn.dataset.epcountry);
    return;
  }
  if(!id) return;
  if(act === 'epsave'){
    const input = $('#wmEndpoint');
    const ep = input ? String(input.value || '').trim() : '';
    if(!ep) return toast('先填 endpoint（IP:端口 或 域名:端口）', true);
    const epInputAtStart = input ? input.value : '';
    const d = await warpWithModalBusy('warpmanage', btn, () => postJSON('/api/warp/endpoint', {id, endpoint: ep}));
    if(!d) return;
    if(d.error) return toast(d.error, true);
    toast('endpoint 已改');
    // 保存成功同步输入框（后端可能规范化）；保存期间用户又改过就不覆盖。
    if(gen === wmGen && id === wmId && input && input.value === epInputAtStart) wmEndpointForce = true;
    if(Array.isArray(d.nodes)) renderWarp(d.nodes);
    renderWarpManage();
    return;
  }
  if(act === 'probe'){
    wmProbeOpen = true;
    wmProbeHint = '测速中…';
    wmProbeItems = [];
    wmProbeId = id;
    renderWarpManage();
    const d = await warpWithModalBusy('warpmanage', btn, () => postJSON('/api/warp/probe', {id}));
    if(!d) return;
    // 关弹窗换了节点：旧测速结果丢弃，不渲染到新节点、候选不串节点。
    if(gen !== wmGen || id !== wmId) return;
    if(d.error){
      wmProbeOpen = true;
      wmProbeHint = d.error;
      wmProbeItems = [];
      renderWarpManage();
      return toast(d.error, true);
    }
    const st = d.stats || {};
    const statLine = st.tried ? '（' + (st.answered || 0) + '/' + st.tried + ' 有回包）' : '';
    if((d.results || []).length){
      wmProbeHint = '服务器侧测速' + statLine + '，结果仅供参考，以客户端网络为准';
      wmProbeItems = d.results.map(r => ({ep: r.endpoint, label: r.endpoint + ' · ' + r.ms + 'ms'}));
    }else{
      wmProbeHint = d.message || '没测到可用 endpoint';
      wmProbeItems = (d.candidates || []).map(ep => ({ep, label: ep}));
    }
    wmProbeOpen = true;
    renderWarpManage();
    return;
  }
  if(act === 'probeclose'){
    // 右上角「收起」：立即隐藏并清空测速列表，解决优选关不了的问题。
    wmProbeOpen = false;
    wmProbeHint = '';
    wmProbeItems = [];
    wmProbeId = '';
    renderWarpManage();
    return;
  }
  if(act === 'transport'){
    const transport = btn.dataset.wtransport;
    if(!transport || transport === (n.transport || 'auto')) return;
    const d = await warpWithModalBusy('warpmanage', btn, () => postJSON('/api/warp/transport', {id, transport}));
    if(!d) return;
    if(d.error) return toast(d.error, true);
    toast('传输已改：' + (transport === 'auto' ? '自动（H3 优先，失败落 H2）'
      : transport === 'h3' ? '只走 H3' : '只走 H2'));
    if(Array.isArray(d.nodes)) renderWarp(d.nodes);
    renderWarpManage();
    return;
  }
  if(act === 'license'){
    // 给已有普通 WARP 身份补绑 WARP+ license（ZeroTrust 身份不显示入口）。
    if(n.zerotrust) return;
    const input = $('#wmLicense');
    const license = input ? String(input.value || '').trim() : '';
    if(!license) return toast('先填 WARP+ license', true);
    const d = await warpWithModalBusy('warpmanage', btn,
      () => postJSON('/api/warp/license', {id, license}));
    if(!d) return;
    if(d.error) return toast(d.error, true);
    if(Array.isArray(d.nodes)) renderWarp(d.nodes);
    renderWarpManage();
    if(d.license_error) return toast(d.license_error, true);
    if(gen === wmGen && id === wmId && input && input.value.trim() === license) input.value = '';
    toast('WARP+ license 已绑定');
    return;
  }
  if(act === 'delete'){
    // 直接删、不弹窗：后端先注销作废（失败也删记录），toast 说清结果。
    const d = await warpWithModalBusy('warpmanage', btn, () => postJSON('/api/warp/delete', {id}));
    if(!d) return;
    if(d.error) return toast(d.error, true);
    let delMsg = d.revoked ? '已删除并作废'
      : d.revocable === false ? '已删除，旧链接仍可用（这条身份不可注销）'
      : d.revoke_error ? '已删除但作废失败，链接仍可用'
      : '旧身份已删除，链接仍可用';
    if(d.message) delMsg += '；' + d.message;
    toast(delMsg, !!d.message || (!d.revoked && !!d.revoke_error && d.revocable !== false));
    // 已关弹窗换了节点就别关新节点的弹窗；列表照常刷新。
    if(gen === wmGen && id === wmId){ closeModal('warpmanage'); warpClearSecrets('warpmanage'); wmId = ''; }
    if(Array.isArray(d.nodes)) renderWarp(d.nodes);
    return;
  }
  if(act === 'regen'){
    if(n.zerotrust){ await openWarpZT(n); return; }
    // 直接执行、不弹窗；旧身份先注销，失败也继续。
    const d = await warpWithModalBusy('warpmanage', btn, () => postJSON('/api/warp/regen', {id}));
    if(!d) return;
    if(d.error){ if(warpShowUnsavedNode(d)) return; return toast(d.error, true); }
    // 成功与 license_error/endpoint_note 合并一条 toast，信息都不丢。
    let msg = d.revoked ? '已重新生成，旧链接已作废'
      : d.revocable === false ? '已重新生成，旧链接仍可用（旧身份不可注销）'
      : d.revoke_error ? '已重新生成，但旧身份作废失败，旧链接仍可用'
      : '已重新生成（旧身份链接仍可用）';
    if(d.endpoint_note) msg += '；' + d.endpoint_note;
    toast(d.license_error ? msg + '；' + d.license_error : msg, !!d.license_error);
    if(gen === wmGen && id === wmId){ closeModal('warpmanage'); warpClearSecrets('warpmanage'); wmId = ''; }
    if(Array.isArray(d.nodes)) renderWarp(d.nodes);
    return;
  }
});

// 点选测速结果 / MASQUE 预设：直接换 endpoint，并同步弹窗输入框、测速区与背景列表。
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-wendpoint]');
  if(!btn) return;
  const card = btn.closest && btn.closest('[data-warp]');
  const id = (card && card.dataset.warp) || wmId;
  if(warpManageBusyFor(id)) return; // 只拦正在操作的那个节点
  const ep = btn.dataset.wendpoint;
  if(!id || !ep) return;
  // 测速候选只属于发起测速的节点，换了节点不许点选旧候选。
  if(btn.closest && btn.closest('#wmProbeList') && wmProbeId && wmProbeId !== id) return;
  const gen = wmGen;
  const epInput = $('#wmEndpoint');
  const epInputAtStart = epInput ? epInput.value : '';
  const d = await warpWithModalBusy('warpmanage', btn,
    () => postJSON('/api/warp/endpoint', {id, endpoint: ep}));
  if(!d) return;
  if(d.error) return toast(d.error, true);
  toast('endpoint 已换');
  if(gen === wmGen && id === wmId){
    closeModal('warpepcountry');
    if(epInput && epInput.value === epInputAtStart) wmEndpointForce = true;
  }
  if(Array.isArray(d.nodes)) renderWarp(d.nodes);
  renderWarpManage();
});

// ================= Reality 偷自己伪装站 =================

var ssState = null;

async function loadSelfSteal(quiet){
  const gen = srvGen;
  try{
    const d = await api('/api/selfsteal');
    if(srvStale(gen)) return;
    if(d.error){ if(!quiet) toast(d.error, true); return; }
    srvData.selfsteal = srvCur;
    renderSelfSteal(d);
  }catch(e){ if(!quiet) toast('读取偷自己伪装站失败', true); }
}

function renderSelfSteal(d){
  ssState = d;
  const box = $('#nSelfStealBox');
  if(!box) return;
  const cur = (d.services || []).find(x => x.id === d.service) || {};
  const domains = d.cert_domains || [];
  const domainOpts = domains.length
    ? domains.map(x => '<option' + (x === d.domain ? ' selected' : '') + '>' + esc(x) + '</option>').join('')
    : '<option value="">（还没有域名证书，先去「Nginx与证书」申请）</option>';
  const svcOpts = (d.services || []).map(x =>
    '<option value="' + esc(x.id) + '"' + (x.id === d.service ? ' selected' : '') + '>'
    + esc(x.label) + (x.installed && x.id !== 'speedtest' ? '（已装）' : '') + '</option>').join('');
  // 状态按真实可达显示：进程在跑但站点打不开是异常，不要报运行中。
  const healthTag = !cur.active ? tag('warn', '没在跑')
    : (d.reachable === false ? tag('bad', '异常：打不开') : tag('ok', '运行中'));
  let html = '<div class="top"><span class="name">'
    + (d.enabled ? esc(d.domain) : '未开启') + '</span>'
    + (d.enabled ? tag('ok', cur.label || '') + healthTag
                 + (d.mode === 'sni' ? tag('', 'SNI 分流') : (d.mode === 'direct' ? tag('', '直连 443') : ''))
                 : '')
    + '</div>';
  if(d.enabled && cur.active && d.reachable === false){
    html += '<div class="share">伪装站打不开' + (d.health_error ? '：' + esc(d.health_error) : '')
      + '。点「更新伪装站」自动修复，或重启服务。</div>';
  }
  if(d.enabled && cur.admin){
    html += '<div class="share">' + esc(cur.label) + ' 管理员：' + esc(cur.admin)
      + ' / ' + esc(cur.password || '') + (cur.version ? '（' + esc(cur.version) + '）' : '') + '</div>';
  }
  html = '<div class="fgrp">' + html + '</div>';
  html += '<div class="fgrp"><label class="field"><span>自己域名</span><select id="ssDomain">'
    + domainOpts + '</select></label></div>'
    + '<div class="fgrp"><label class="field"><span>伪装站</span><select id="ssService">'
    + svcOpts + '</select></label></div>'
    + '<div class="fgrp"><div class="ssacts">'
    + '<button class="primary" data-ssact="enable">' + (d.enabled ? '切换' : '开启') + '</button>';
  if(d.enabled){
    html += '<button data-ssact="update">更新伪装站</button>'
      + '<button data-ssact="restart">重启服务</button>'
      + '<button data-ssact="stop">停止服务</button>'
      + '<button data-ssact="start">启动服务</button>';
    if(cur.admin) html += '<button data-ssact="password">改管理员密码</button>';
    html += '<button class="danger" data-ssact="disable">卸载</button>';
  }
  html += '</div></div>';
  box.innerHTML = html;
  // 按钮固定排成两行：列数 = 按钮数的一半（向上取整）
  const acts = box.querySelector('.ssacts');
  if(acts) acts.style.gridTemplateColumns = 'repeat(' + Math.ceil(acts.children.length / 2) + ',minmax(0,1fr))';
  dselEnhanceAll();
}

document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-ssact]');
  if(!btn) return;
  const act = btn.dataset.ssact;
  if(act === 'enable'){
    const domain = $('#ssDomain').value, service = $('#ssService').value;
    if(!domain) return toast('先选一个已有域名证书的域名', true);
    const d = await withBusy(btn, () => postJSON('/api/selfsteal/enable', {domain, service}));
    if(d.error) return toast(d.error, true);
    toast(d.mode === 'sni' ? '伪装站已开启：443 与原有站点按 SNI 共用' : '伪装站已开启');
    renderSelfSteal(d);
    return;
  }
  if(act === 'update'){
    const d = await withBusy(btn, () => postJSON('/api/selfsteal/update', {}));
    if(d.error) return toast(d.error, true);
    toast(d.message || '伪装站已更新');
    renderSelfSteal(d);
    return;
  }
  if(act === 'disable'){
    const msg = (ssState && ssState.mode === 'sni')
      ? '卸载伪装站？SNI 分流的偷自己节点（对外 443）会断连；443 SNI 分流和原有站点保留不动，只撤掉伪装站。'
      : '卸载伪装站？正在用它握手的偷自己节点会断连。';
    if(!(await confirmBox(msg))) return;
    const d = await withBusy(btn, () => postJSON('/api/selfsteal/disable', {}));
    if(d.error) return toast(d.error, true);
    toast('伪装站已卸载');
    renderSelfSteal(d);
    return;
  }
  if(act === 'start' || act === 'stop' || act === 'restart'){
    const d = await withBusy(btn, () => postJSON('/api/selfsteal/service', {action: act}));
    if(d.error) return toast(d.error, true);
    toast('已' + (act === 'start' ? '启动' : act === 'stop' ? '停止' : '重启'));
    renderSelfSteal(d);
    return;
  }
  if(act === 'password'){
    const v = await promptBox('新的管理员密码（至少 8 位）', '');
    if(v === null) return;
    const d = await withBusy(btn, () => postJSON('/api/selfsteal/password',
      {service: ssState && ssState.service, password: v.trim()}));
    if(d.error) return toast(d.error, true);
    toast('管理员密码已改');
    renderSelfSteal(d);
    return;
  }
});

// ================= 初始化 =================

function initAdmin(){
  // 深色下拉：面板里所有原生 select 都换掉（含之后动态加进来的）。
  dselEnhanceAll();
  // 确认弹窗的按钮：确定 / 取消；点遮罩也算取消（覆盖 app.js 里给全部
  // .modal 设的通用“点遮罩关闭”，否则关了弹窗 Promise 永远不 resolve）。
  const cfOk = $('#cfOk'), cfCancel = $('#cfCancel'), cfBox = $('#confirmbox');
  if(cfOk) cfOk.onclick = () => cfDone(true);
  if(cfCancel) cfCancel.onclick = () => cfDone(false);
  if(cfBox) cfBox.onclick = e => { if(e.target === cfBox) cfDone(false); };
  // 输入弹窗的按钮：确定返回输入值 / 取消返回 null；点遮罩也算取消；回车 = 确定。
  const pfOk = $('#pfOk'), pfCancel = $('#pfCancel'), pfBox = $('#promptbox'), pfInput = $('#pfInput');
  if(pfOk) pfOk.onclick = () => pfDone(pfInput ? pfInput.value : '');
  if(pfCancel) pfCancel.onclick = () => pfDone(null);
  if(pfBox) pfBox.onclick = e => { if(e.target === pfBox) pfDone(null); };
  if(pfInput) pfInput.addEventListener('keydown', e => { if(e.key === 'Enter') pfDone(pfInput.value); });
  // 顶部标签
  let saved = 'tunnels';
  try{ saved = localStorage.getItem('fanout-tab') || 'tunnels'; }catch(e){}
  if(!PANES.includes(saved)) saved = 'tunnels';
  switchTab(saved, false);
  loadNodes(true);

  $('#nodeNew').onclick = openNodeCreate;
  loadWarp(true);
  loadTsubasa(true);
  if($('#tsubasaAdd')) $('#tsubasaAdd').onclick = async e => {
    const port = parseInt(($('#tsubasaPort') || {}).value, 10);
    if(!port || port < 1024 || port > 65528) return toast('端口要在 1024-65528 之间（占连续 8 个 UDP 端口）', true);
    const gen = srvGen;
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/tsubasa/add', {port}));
    if(srvStale(gen)) return;
    if(d.error) return toast(d.error, true);
    toast('Tsubasa 节点已添加，链接已生成');
    if(d.warning) setTimeout(() => toast(d.warning, true), 1200);
    if(d.node) renderTsubasa({node: d.node});
    else loadTsubasa(true);
  };
  if($('#ncSelfSteal')) $('#ncSelfSteal').onchange = syncNcSelfSteal;
  // 点遮罩关弹窗也清 license/token/secret 残留（data-close 与 Esc 在文件上方已处理）。
  ['warpbox', 'warpztbox', 'warpmanage'].forEach(id => {
    const m = $('#' + id);
    if(m && m.addEventListener) m.addEventListener('click', e => {
      if(e.target === m) warpClearSecrets(id);
    });
  });
  // 团队名/客户端 ID 改动后实时重算已保存密钥能不能沿用（占位符提示）。
  ['#warpZTTeam', '#warpZTClientID'].forEach(sel => {
    const el = $(sel);
    if(el && el.addEventListener) el.addEventListener('input', applyWarpZTSaved);
  });
  var warpGenGen = 0; // 生成弹窗代次：每次打开 +1
  $('#warpNew').onclick = () => {
    warpGenGen++;
    $('#warpName').value = '';
    $('#warpLicense').value = '';
    openModal('warpbox');
  };
  $('#warpGo').onclick = async e => {
    if(warpBusyModals.warpbox) return;
    const gen = warpGenGen;
    const body = {name: $('#warpName').value.trim(), type: $('#warpType').value,
      license: $('#warpLicense').value.trim()};
    const d = await warpWithModalBusy('warpbox', (e && e.currentTarget),
      () => postJSON('/api/warp/generate', body));
    if(!d) return;
    if(d.error){ if(warpShowUnsavedNode(d)) return; return toast(d.error, true); }
    if(gen === warpGenGen){ closeModal('warpbox'); warpClearSecrets('warpbox'); }
    // 成功与 license_error 合并一条 toast，两条信息都不丢。
    toast(d.license_error ? 'WARP 节点已生成；' + d.license_error : 'WARP 节点已生成',
      !!d.license_error);
    renderWarp(d.nodes || []);
  };
  if($('#warpZTNew')) $('#warpZTNew').onclick = () => openWarpZT(null);
  if($('#warpSubTabVPNGate')) $('#warpSubTabVPNGate').onclick = () => switchWarpSubTab('vpngate');
  if($('#warpSubTabEndpoints')) $('#warpSubTabEndpoints').onclick = () => switchWarpSubTab('endpoints');
  if($('#warpSubCopy')) $('#warpSubCopy').onclick = () => {
    const v = $('#warpSubURL').value;
    if(v) copy(v, '订阅链接已复制');
  };
  if($('#warpSubRefresh')) $('#warpSubRefresh').onclick = async e => {
    const kind = warpSubKind();
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/warp/vpngate-sub/refresh', {kind, warp_id: warpSubCurrentID()}));
    if(d.error) return toast(d.error, true);
    renderWarpSub(d);
    toast(kind === 'endpoints'
      ? '端点已刷新：' + (d.endpoints || 0) + ' 条'
      : '出口已刷新：' + (d.exits || 0) + ' 条');
  };
  if($('#warpSubReset')) $('#warpSubReset').onclick = async e => {
    const kind = warpSubKind();
    if(!(await confirmBox('重置后「' + warpSubTabLabel(kind) + '」的旧订阅链接立即失效，Throne 里要换新链接；另一组订阅不受影响。继续？'))) return;
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/warp/vpngate-sub/reset-token', {kind, warp_id: warpSubCurrentID()}));
    if(d.error) return toast(d.error, true);
    renderWarpSub(d);
    toast('令牌已重置');
  };
  if($('#warpSubDelete')) $('#warpSubDelete').onclick = async e => {
    const kind = warpSubKind();
    if(!(await confirmBox('删除当前「' + warpSubTabLabel(kind) + '」订阅？\n只会重置这一组的令牌；另一组订阅不受影响。Nginx 里为 /sub-warp/ 加的配置仅在另一组也没在用该域名时才会清理。'))) return;
    const d = await withBusy(e && e.currentTarget, () => postJSON('/api/warp/vpngate-sub/delete', {kind}));
    if(d.error) return toast(d.error, true);
    renderWarpSub(d);
    closeModal('warpsubbox');
    toast(d.nginx_message ? '已删除订阅 · ' + d.nginx_message : '已删除订阅');
  };
  if($('#warpSubDomain')) $('#warpSubDomain').onchange = () => updateWarpSubDomainHint();
  if($('#warpSubSave')) $('#warpSubSave').onclick = async e => {
    const d = await withBusy(e && e.currentTarget, warpSubSave);
    if(!d) return;
    renderWarpSub(d);
    toast(d.nginx_message ? '订阅设置已保存 · ' + d.nginx_message : '订阅设置已保存');
  };
  if($('#warpSubEnabled')) $('#warpSubEnabled').onchange = async e => {
    const kind = warpSubKind();
    // 开启/关闭一并带上当前下拉选的域名：先选域名再勾开启时，链接直接
    // 用所选域名生成，不再丢弃选择、回落到已存的面板域名。
    const domainEl = $('#warpSubDomain');
    const d = await postJSON('/api/warp/vpngate-sub/config', {kind, enabled: e.target.checked, warp_id: warpSubCurrentID(), domain: domainEl ? domainEl.value : ''});
    if(d.error){ e.target.checked = !e.target.checked; return toast(d.error, true); }
    renderWarpSub(d);
    toast((d.enabled ? '订阅已开启' : '订阅已关闭') + (d.nginx_message ? ' · ' + d.nginx_message : ''));
  };
  if($('#warpZTDeleteSaved')) $('#warpZTDeleteSaved').onclick = async e => {
    if(warpBusyModals.warpztbox) return; // 注册进行中不许删 saved，免得被注册成功复活
    if(!(await confirmBox('删除已保存的 Zero Trust 信息？\n团队名、客户端 ID 和加密保存的密钥都会删掉，下次注册要重新填。'))) return;
    if(warpBusyModals.warpztbox) return;
    const btn = e && e.currentTarget;
    const sv = warpZTSaved || {};
    let d;
    try{
      d = await warpWithModalBusy('warpztbox', btn,
        () => api('/api/warp/zerotrust/saved', {method: 'DELETE'}));
    }catch(err){
      return toast('删除失败：' + String((err && err.message) || err), true);
    }
    if(!d) return;
    if(d && d.error) return toast(d.error, true);
    warpZTSaved = {saved: false};
    // 只清与已保存记录对上的回填值，用户自己改过的输入不动。
    if($('#warpZTTeam') && sv.team
      && $('#warpZTTeam').value.trim().toLowerCase() === String(sv.team).trim().toLowerCase()
      && !warpZTReplaceId) $('#warpZTTeam').value = '';
    if($('#warpZTClientID') && sv.client_id
      && $('#warpZTClientID').value.trim() === sv.client_id) $('#warpZTClientID').value = '';
    applyWarpZTSaved();
    toast('已删除保存的 Zero Trust 信息');
  };
  if($('#warpZTModePaste')) $('#warpZTModePaste').onclick = () => {
    if(!warpBusyModals.warpztbox) setWarpZTMode('paste');
  };
  if($('#warpZTModeSvc')) $('#warpZTModeSvc').onclick = () => {
    if(!warpBusyModals.warpztbox) setWarpZTMode('service');
  };
  if($('#warpZTLogin')) $('#warpZTLogin').onclick = () => {
    if(warpBusyModals.warpztbox) return;
    const team = $('#warpZTTeam').value.trim().toLowerCase();
    if(!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(team))
      return toast('团队名格式不对：小写字母、数字和连字符', true);
    window.open('https://' + team + '.cloudflareaccess.com/warp', '_blank');
  };
  if($('#warpZTGo')) $('#warpZTGo').onclick = async e => {
    if(warpBusyModals.warpztbox) return;
    const gen = warpZTGen;
    const replaceId = warpZTReplaceId;
    const body = {team: $('#warpZTTeam').value.trim().toLowerCase(),
      name: $('#warpZTName').value.trim(), replace_id: replaceId};
    if(warpZTMode === 'service'){
      body.client_id = $('#warpZTClientID').value.trim();
      body.client_secret = $('#warpZTClientSecret').value;
      if(!body.client_id.endsWith('.access'))
        return toast('客户端 ID 格式不对：应以 .access 结尾', true);
      // 已保存密钥只在团队名+客户端 ID 都对上时才沿用，对不上必须自己填。
      const hasSavedSecret = warpZTSavedMatch();
      if(!body.client_secret && !hasSavedSecret) return toast('先填客户端密钥', true);
      if(!body.client_secret) body.use_saved_secret = true;
    }else{
      body.token = $('#warpZTToken').value;
      if(!body.token.trim()) return toast('先粘贴登录成功页源码或令牌', true);
    }
    const d = await warpWithModalBusy('warpztbox', (e && e.currentTarget),
      () => postJSON('/api/warp/zerotrust', body));
    if(!d) return;
    if(gen === warpZTGen && $('#warpZTClientSecret')) $('#warpZTClientSecret').value = '';
    if(d.error){ if(warpShowUnsavedNode(d)) return; return toast(d.error, true); }
    // revoke_error / saved_error 明示，不一律报成功（与普通 regen 同口径）。
    let msg = replaceId ? 'ZeroTrust 身份已重新生成' : 'ZeroTrust 节点已注册';
    let bad = false;
    if(replaceId){
      if(d.revoked) msg += '，旧链接已作废';
      else if(d.revocable === false) msg += '，旧链接仍可用（旧身份不可注销）';
      else if(d.revoke_error){ msg = '已重新生成，但旧身份作废失败，旧链接仍可用'; bad = true; }
      else msg += '（旧身份链接仍可用）';
    }else if(d.revoke_error && d.revocable !== false){
      msg += '；旧身份作废失败，旧链接仍可用';
      bad = true;
    }
    if(d.endpoint_note) msg += '；' + d.endpoint_note;
    if(d.saved_error){ msg += '；注册信息保存失败：' + d.saved_error; bad = true; }
    if(gen === warpZTGen){
      $('#warpZTToken').value = '';
      closeModal('warpztbox');
      warpClearSecrets('warpztbox');
      warpZTReplaceId = '';
    }
    toast(msg, bad);
    renderWarp(d.nodes || []);
    // 注册中关掉重开了弹窗：saved 已被本次注册更新，刷新状态区与占位符
    // 比对（只更新 saved 信息，不回填/覆盖用户当前输入）。
    const ztBox = $('#warpztbox');
    if(gen !== warpZTGen && ztBox && ztBox.classList && ztBox.classList.contains('open')){
      const gen2 = warpZTGen;
      try{
        const sv = await api('/api/warp/zerotrust/saved');
        if(gen2 === warpZTGen && sv && !sv.error){
          warpZTSaved = (sv.saved || sv.secret_error) ? sv : {saved: false};
          applyWarpZTSaved();
        }
      }catch(e){}
    }
  };
  // 新建 cf 隧道先弹窗输端口：留空默认 8101，填了校验合法性，
  // 冲突由后端拒绝并在弹窗内报错（不关弹窗、不静默换端口）。
  $('#quickNew').onclick = () => {
    $('#quickNewPort').value = '';
    const err = $('#quickNewErr');
    err.hidden = true; err.textContent = '';
    openModal('quicknewbox');
  };
  $('#quickNewGo').onclick = async e => {
    const err = $('#quickNewErr');
    const raw = ($('#quickNewPort').value || '').trim();
    const port = raw === '' ? 8101 : Number(raw);
    if(!Number.isInteger(port) || port < 1 || port > 65535){
      err.hidden = false;
      err.textContent = '端口要在 1-65535 之间，留空默认 8101';
      return;
    }
    err.hidden = true; err.textContent = '';
    const d = await withBusy(e && e.currentTarget, () =>
      postJSON('/api/nodes/create', {kind: 'cf-quick', quick: true, port}));
    if(d.error){
      err.hidden = false;
      err.textContent = d.error;
      return;
    }
    closeModal('quicknewbox');
    toast('cf隧道已建好');
    loadNodes();
  };
  $('#ciVerify').onclick = ciVerify;
  $('#nodeRefresh').onclick = async e => { await withBusy((e && e.currentTarget), () => loadNodes()); toast('已刷新'); };
  $('#ncProto').onchange = updateComboProto;
  $('#ncTransport').onchange = updateComboTransport;
  $('#ncSecurity').onchange = updateComboFields;
  $('#ncEnc').onchange = syncNcFlow;
  $('#ncDomain').onchange = syncNcSelfDomain;
  $('#ncSelfDomain').onchange = syncNcSelfDomain;
  $('#ncSelfDomain').oninput = syncNcSelfDomain;
  $('#ncECH').onchange = syncNcDetails;
  $('#ncRealityRegen').onclick = regenerateNcRealityKeypair;
  $('#ncRealityPriv').onchange = deriveNcRealityPub;
  $('#ncHop').onchange = () => { $('#ncHopRange').hidden = !$('#ncHop').checked; };
  $('#ncObfs').onchange = () => {
    const gecko = $('#ncObfs').value === 'gecko';
    if($('#ncPktBox')) $('#ncPktBox').hidden = !gecko;
    if(gecko) geckoPktFillRandom('nc');
  };
  if($('#ncPktRandom')) $('#ncPktRandom').onclick = () => geckoPktFillRandom('nc');
  $('#ncCancel').onclick = () => closeModal('nodecreate');
  $('#ncGo').onclick = async () => {
    const certDomain = $('#ncDomain').value || '';
    const selfDomain = (!$('#ncSelfDomainWrap').hidden ? $('#ncSelfDomain').value.trim() : '');
    const body = {protocol: $('#ncProto').value, transport: $('#ncTransport').value,
      security: $('#ncSecurity').value, port: Number($('#ncPort').value) || 0,
      sni: ncSelfStealOn() ? '' : ($('#ncSNICustom').value.trim() || $('#ncSNI').value), domain: certDomain,
      handshake: $('#ncHandshake').value.trim(),
      // v1.5.19：VLESS 加密复选框（只在 VLESS 协议下显示）；自签证书域名
      // （只在选了自签证书时传，空着就用共享自签证书）。
      enc: $('#ncProto').value === 'vless' && !!($('#ncEnc') && $('#ncEnc').checked),
      self_domain: selfDomain};
    // v1.7.63：自定义备注 / 监听地址 / 外部地址端口 / 传输与 TLS / Reality 细项 / 高级选项
    body.remark = $('#ncRemark').value.trim();
    body.listen = $('#ncListenWrap').hidden ? '' : ($('#ncListen').value.trim() || '::');
    body.external_host = $('#ncExternalHost').value.trim();
    body.external_port = Number($('#ncExternalPort').value) || 0;
    if(!body.external_host && body.external_port) return toast('填了外部端口也要填外部地址', true);
    {
      const tr = $('#ncTransport').value;
      const supPath = ['ws', 'http', 'httpupgrade', 'xhttp', 'xhttp-udp'].includes(tr);
      if(supPath){ body.path = $('#ncPath').value.trim(); body.host = $('#ncHost').value.trim(); }
      if(['xhttp', 'xhttp-udp'].includes(tr)) body.xhttp_mode = $('#ncXHTTPMode').value;
      if(tr === 'grpc') body.service_name = $('#ncServiceName').value.trim();
      if(!$('#ncTFOWrap').hidden && $('#ncTFO').checked) body.tcp_fast_open = true;
    }
    if(!$('#ncTLSOptions').hidden){
      body.alpn = $('#ncALPN').value;
      body.tls_min = $('#ncTLSMin').value;
      body.tls_max = $('#ncTLSMax').value;
      body.disable_sni = !!$('#ncDisableSNI').checked;
      body.allow_insecure = !ncSelfCertPinned() && !!$('#ncAllowInsecure').checked;
      body.ech = !!$('#ncECH').checked;
    }
    if(!$('#ncRealityOptions').hidden){
      body.reality_fp = $('#ncRealityFP').value || 'firefox';
      body.reality_private_key = $('#ncRealityPriv').value.trim();
      body.reality_short_ids = $('#ncRealityShortIDs').value.trim();
      body.reality_max_time_diff = $('#ncRealityMaxDiff').value.trim();
    }
    body.sniff = !!$('#ncSniff').checked;
    body.bound_outbound = $('#ncBoundOutbound').value || '';
    if(!$('#ncQuotaGrid').hidden){
      const tw = $('#ncTrafficWrap');
      const tgb = (tw && tw.hidden) ? 0 : (Number($('#ncTrafficGB').value) || 0);
      if(tgb < 0) return toast('流量上限不能为负数', true);
      if(tgb) body.traffic_gb = tgb;
      const ed = Number($('#ncExpireDays').value) || 0;
      if(!Number.isInteger(ed) || ed < 0) return toast('到期天数要填非负整数', true);
      if(ed) body.expire_days = ed;
    }
    if(ncSelfStealOn()){
      if(!$('#ncSSDomain').value) return toast('先选自己域名', true);
      if(ncSrvPicked().length > 1) return toast('偷自己一次只能建一台', true);
      body.self_steal = true;
      body.self_steal_service = $('#ncSSService').value;
      body.domain = $('#ncSSDomain').value;
      body.sni = '';
    }
    if($('#ncProto').value === 'tuic') body.congestion = $('#ncCongestion').value;
    if($('#ncProto').value === 'wireguard'){
      const mtu = Number($('#ncMTU').value) || 0;
      if(mtu && (mtu < 576 || mtu > 9000)) return toast('MTU 要在 576-9000 之间（留空默认 1280）', true);
      if(mtu) body.mtu = mtu;
    }
    ncFlowBody(body);
    if($('#ncProto').value === 'trojan'){
      const fbServer = $('#ncFallbackServer').value.trim(), fbPort = Number($('#ncFallbackPort').value) || 0;
      if(!!fbServer !== !!fbPort) return toast('Trojan fallback 地址和端口要同时填（或都不填）', true);
      if(fbServer){ body.fallback_server = fbServer; body.fallback_port = fbPort; }
    }
    if($('#ncProto').value === 'hysteria2'){
      body.obfs = $('#ncObfs').value;
      if(body.obfs === 'gecko'){
        const pkt = geckoPktRead('nc');
        if(!pkt) return toast('包长要填整数，0 < min ≤ max ≤ 2048', true);
        Object.assign(body, pkt);
      }
      const mq = masqRead('nc');
      if(!mq.ok) return toast(mq.error, true);
      if(mq.spec) body.masquerade = mq.spec;
      body.bbr_profile = $('#ncBBRProfile').value;
      const up = Number($('#ncUpMbps').value) || 0, down = Number($('#ncDownMbps').value) || 0;
      if(up < 0 || down < 0) return toast('带宽不能为负数', true);
      body.up_mbps = up; body.down_mbps = down;
      body.ignore_client_bw = !!$('#ncIgnoreClientBW').checked;
      if($('#ncHop').checked){
        const min = Number($('#ncHopMin').value), max = Number($('#ncHopMax').value || (min ? min + 100 : 0));
        if(!min || !max) return toast('填跳跃起始端口', true);
        if(max <= min) return toast('结束端口要大于起始端口', true);
        body.hop_min = min; body.hop_max = max;
      }
    }
    const targets = ncSrvPicked();
    if(!targets.length) return toast('至少选一台 VPS', true);
    const btn = $('#ncGo');
    if(targets.length === 1 && targets[0] === srvCur){
      const d = await withBusy(btn, () => postJSON('/api/nodes/create', body));
      if(d.error){
        // 入站已建出来、只是后面的配额 / 绑定出站没写成：关窗并刷新列表，
        // 不然用户看报错重试会又建出一条重复入站。
        if(String(d.error).includes('入站已创建')){ closeModal('nodecreate'); loadNodes(); }
        return toast(d.error, true);
      }
      closeModal('nodecreate');
      toast('已添加 ' + (d.node && d.node.tag || body.protocol));
      loadNodes();
      return;
    }
    const res = await withBusy(btn, () => createOnServers(body, targets));
    const bad = res.filter(r => !r.ok).length;
    $('#ncResult').innerHTML = ncResultHTML(res);
    $('#ncResult').hidden = false;
    loadNodes();
    if(!bad){ closeModal('nodecreate'); toast('已添加到 ' + res.length + ' 台'); }
    else toast(bad + ' 台失败', true);
  };

  $('#subNew').onclick = openSubAdd;
  $('#saCancel').onclick = () => closeModal('subadd');
  $('#saGo').onclick = submitSubAdd;
  $('#smDomainBtn').onclick = openSubSiteBox;
  $('#ssCancel').onclick = () => closeModal('subsitebox');
  $('#ssGo').onclick = submitSubSite;

  $('#ngxNew').onclick = openProxySheet;
  $('#pxCancel').onclick = () => closeModal('pxnew');
  $('#pxGo').onclick = e => withBusy((e && e.currentTarget), submitProxy);
  $('#ngxReload').onclick = async e => {
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/nginx/service', {action: 'reload'}));
    if(d.error) return toast(d.error, true);
    toast('nginx 已重载'); loadInfra();
  };
  $('#ngxTest').onclick = async e => {
    const d = await withBusy((e && e.currentTarget), () => api('/api/nginx/status'))
      .catch(err => ({error: String((err && err.message) || err)}));
    if(d.error) return toast('测试失败：' + d.error, true);
    const st = (d && d.status) || {};
    toast(st.test_ok ? 'nginx -t 通过' : ('配置有错：' + (st.test_err || '')), !st.test_ok);
  };
  $('#nsCancel').onclick = () => closeModal('ngxsite');
  $('#nssave').onclick = e => withBusy((e && e.currentTarget), submitSite);
  $('#nsdel').onclick = async e => {
    const name = $('#nsname').value;
    if(!(await confirmBox('删除 ' + name + '？'))) return;
    const d = await withBusy((e && e.currentTarget), () => postJSON('/api/nginx/delete', {name, user_site: $('#nsuser').value === '1'}));
    if(d.error) return toast(d.error, true);
    closeModal('ngxsite'); toast('已删除'); loadInfra();
  };

  $('#certMgrOpen').onclick = () => openModal('certmgr');
  $('#certNew').onclick = openCertIssue;
  $('#ciCancel').onclick = () => closeModal('certnew');
  $('#ciGo').onclick = submitCertIssue;
  $('#ccnKind').onchange = syncCredNewKind;
  $('#ccnCancel').onclick = () => closeModal('cfcrednew');
  $('#ccnSave').onclick = e => withBusy((e && e.currentTarget), submitCredNew);
  $('#rnKind').onchange = syncRnKind;
  $('#rnCancel').onclick = () => closeModal('certrenew');
  $('#rnGo').onclick = submitRenew;
  $('#rnAutoToggle').onclick = toggleCertAutoDomain;
  $('#rnLogBtn').onclick = toggleCertRenewLog;
  // 续期弹窗里已有凭证时也能再加一个：点“添加凭证”展开内嵌表单，点“保存凭证”保存
  $('#rnAddBtn').onclick = () => { $('#rnAdd').hidden = false; };
  $('#rnAddSave').onclick = e => withBusy((e && e.currentTarget), submitRenewAdd);
  // 更换凭证：展开/收起完整 radio 列表
  $('#rnChangeBtn').onclick = () => {
    rnPickOpen = !rnPickOpen;
    $('#rnList').hidden = !rnPickOpen;
    $('#rnChangeBtn').textContent = rnPickOpen ? '收起列表' : '更换凭证';
  };
  // 在完整列表里选了一个凭证：摘要更新为新选的，列表收起，开始续期用新选的
  const rnListEl = $('#rnList');
  if(rnListEl) rnListEl.addEventListener('change', e => {
    const r = e.target;
    if(!r || r.name !== 'rnCred') return;
    rnSelectedId = r.value;
    renderRnCurrent();
    rnPickOpen = false;
    rnListEl.hidden = true;
    const cb = $('#rnChangeBtn');
    if(cb) cb.textContent = '更换凭证';
  });
  // 节点证书选择弹窗：确认绑定
  $('#ncGoBind').onclick = submitNodeCertBind;

  $('#fwSync').onclick = openFwAllow;
  $('#opRefresh').onclick = async e => { await withBusy((e && e.currentTarget), loadOplog); };
  $('#logclose').onclick = () => closeModal('logbox');
  // v1.5.33：顶部 CF 按钮（设置齿轮左边），打开 Cloudflare 管理弹窗。
  $('#cfBtn').onclick = openCFManage;
  // v1.7.75：#cfmanage 底栏右侧「权限」打开 CF Token 权限说明弹窗（叠在 #cfmanage 之上）。
  $('#cfmPerms').onclick = () => openModal('cfperms');
  if(typeof initServers === 'function') initServers();
  if(typeof initTerm === 'function') initTerm();
  if(typeof initFiles === 'function') initFiles();
  if(typeof initFw === 'function') initFw();
  if(typeof initUnlock === 'function') initUnlock();
  if(typeof initSSH === 'function') initSSH();
}

let adminInited = false;
function bootAdmin(){
  if(adminInited) return;
  adminInited = true;
  initAdmin();
}
document.addEventListener('DOMContentLoaded', bootAdmin);
if(document.readyState !== 'loading') bootAdmin();

