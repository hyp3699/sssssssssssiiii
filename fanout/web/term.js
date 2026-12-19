/* 全屏终端工作区（v1.7.22 起多会话）：本机 / 子机的网页终端与 SSH 终端都是一张标签，
   各有自己的 xterm、WebSocket 与服务端会话；切走只是藏起来，后台照旧连着。
   登录着直接换一次性票据（v1.7.17 起不再重新验证），再开 WebSocket。
   依赖 app.js 的 $ / esc / toast / srvCur / openModal / closeModal，
   servers.js 的 srvName，admin.js 的 postJSON。xterm.js 打开时才加载。 */

var termTarget = 'local';
var termSess = null;

function termNonce(){
  const s = document.querySelector('script[nonce]');
  return (s && (s.nonce || (s.getAttribute && s.getAttribute('nonce')))) || '';
}

function termAsset(tag, attrs){
  return new Promise((ok, bad) => {
    const id = 'asset-' + (attrs.src || attrs.href);
    if(document.getElementById(id)) return ok();
    const e = document.createElement(tag);
    e.id = id;
    Object.keys(attrs).forEach(k => { e[k] = attrs[k]; });
    e.onload = () => ok();
    e.onerror = () => bad(new Error('加载失败'));
    (document.head || document.body).appendChild(e);
  });
}

async function termLoadLib(){
  if(window.Terminal && window.FitAddon) return;
  // xterm 运行时会插 <style>：带上页面 nonce，CSP 才放行
  const n = termNonce();
  if(n && !document.__termStyleNonce){
    const orig = document.createElement.bind(document);
    document.createElement = function(t, o){
      const e = orig(t, o);
      if(String(t).toLowerCase() === 'style') e.nonce = n;
      return e;
    };
    document.__termStyleNonce = true;
  }
  await termAsset('link', {rel: 'stylesheet', href: 'vendor/xterm.css'});
  await termAsset('script', {src: 'vendor/xterm.js'});
  await termAsset('script', {src: 'vendor/addon-fit.js'});
}

// v1.7.17：开终端不再重新验证，登录着就直接换一次性票据；
// v1.7.21：票据接口也要过 12 小时安全验证，没验过就先弹验证窗，验完自动接着开。
// v1.7.22：这一台已经开着终端就切回那个标签（不重开、不断前面连着的其他会话）。
// v1.7.23：fresh = 从「新终端」选择器来，同一台也再开一个会话。
var termOpening = false;
async function openTermAuth(id, fresh){
  termTarget = id || srvCur || 'local';
  const open0 = fresh ? null : termFindTab('term', termTarget);
  if(open0){ termReopen(); termActivate(open0, true); return; }
  if(termOpening) return;
  termOpening = true;
  let d;
  try{ d = await postJSON('/api/term/ticket', {server: termTarget}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  finally{ termOpening = false; }
  if(d && d.need_unlock){
    unlockReset();
    if(await requireUnlock()) return openTermAuth(id, fresh);
    return;
  }
  if(!d || d.error || !d.ticket) return toast((d && d.error) || '失败', true);
  openTerm(d.ticket, d.name || srvName(termTarget), null, {mode: 'term', server: termTarget});
}

// 票据不进 URL（会落进 nginx 访问日志 / 浏览器历史），放在 WebSocket 子协议里。
// path 默认网页终端，SSH 传 'api/ssh/ws'。
function termWSURL(cols, rows, path){
  const u = new URL(path || 'api/term/ws', location.href);
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
  u.hash = '';
  u.search = new URLSearchParams({cols: String(cols), rows: String(rows)}).toString();
  return u.toString();
}

function termProtocols(ticket, proto){ return [proto || 'fanout-term', 't.' + ticket]; }
// 续连：令牌同样只放子协议
function termResumeProtocols(tok, proto){ return [proto || 'fanout-term', 'r.' + tok]; }

function termState(t, s){
  s = s || termSess;
  if(s) s.state = t || '';
  if(s && s !== termSess) return;
  const el = $('#tvState');
  if(el) el.textContent = t || '';
}

function termCtl(raw){
  let c;
  try{ c = JSON.parse(raw); }catch(e){ return null; }
  return c && typeof c === 'object' ? c : null;
}

// 服务端文本帧：{"t":"exit"|"idle"|"error"|"gone"|"taken","msg":"…"}；sess / hb 不显示
function termCtlMsg(raw){
  const c = termCtl(raw);
  if(!c) return '';
  return {exit: '已退出', idle: '空闲超时', error: c.msg || '连接失败', gone: '已断开', taken: '已断开'}[c.t] || '';
}

// 断线重连：退避，切到后台就等回前台再连；超过次数算断开
var TERM_BACKOFF = [500, 1000, 2000, 4000, 8000, 15000];
var TERM_MAX_TRIES = 40;
var TERM_STALE = 60000; // 服务端 25 秒一次 hb，一分钟没动静就当连接已死
var TERM_SAVE = 'fanoutTerm';

function termStore(){
  try{ return typeof sessionStorage !== 'undefined' ? sessionStorage : null; }catch(e){ return null; }
}

/* ---- 多个终端会话（v1.7.22）----
   本机、子机的网页终端与 SSH 终端都在这一套里：每个标签一个 xterm 实例、一条 WebSocket、
   一个服务端会话。切走只是把容器藏起来（连着的就一直连着，后台输出照旧进各自的缓冲），
   切回来时 refit 重画。顶栏「关闭」只关当前这个，最后一个关掉才收起整个终端。 */
var termTabs = [];
var termSeq = 0;

function termTabSaveList(){
  return termTabs.filter(s => s.token && !s.over).map(s => ({id: s.id, server: s.server, host: s.hostID || '',
    name: s.name, token: s.token, mode: s.mode}));
}

// 记进 sessionStorage：页面被系统回收后回来把每个标签都接回去。
// 顶层放当前标签（老版本只认顶层），tabs 放全部。
function termSave(){
  const st = termStore();
  if(!st) return;
  const tabs = termTabSaveList();
  if(!tabs.length){
    try{ st.removeItem(TERM_SAVE); }catch(e){}
    return;
  }
  const cur = termSess && tabs.find(x => x.id === termSess.id);
  const top = cur || tabs[0];
  try{
    st.setItem(TERM_SAVE, JSON.stringify({server: top.server, name: top.name, token: top.token,
      mode: top.mode, host: top.host || '', tabs}));
  }catch(e){}
}

// 会话结束 / 关闭：按剩下的标签重写一遍（一个不剩就删掉）
function termForget(){ termSave(); }

function termHidden(){ return typeof document !== 'undefined' && !!document.hidden; }

// xterm 的自定义按键处理：输入法回车（同 CloudSSH）+ 电脑上 Ctrl+Shift+C 复制选区（Ctrl+C 仍是中断）
function termKeyEvent(s, e){
  if(e.key === 'Enter'){
    // 同 CloudSSH：输入法用回车确认候选时，这一轮回车（keydown→keyup）交给浏览器，不发 \r
    if(e.type === 'keydown') s.imeConfirmEnter = !!(s.imeComposing || e.isComposing || e.keyCode === 229);
    const confirming = s.imeConfirmEnter || s.imeComposing || e.isComposing;
    if(e.type === 'keyup') s.imeConfirmEnter = false;
    if(confirming) return false;
  }
  if(e.ctrlKey && e.shiftKey && !e.altKey && (e.key === 'C' || e.key === 'c' || e.code === 'KeyC')){
    if(e.type === 'keydown'){ e.preventDefault && e.preventDefault(); termCopySel(s); }
    return false;
  }
  return true;
}

// 开一个终端标签：普通网页终端与 SSH 终端都走这里。
// 调用方决定是「接回已有标签」还是「再开一个」（见 openTermAuth / ssh.js）。
async function openTerm(ticket, name, resume, opts){
  opts = opts || {};
  try{ await termLoadLib(); }catch(e){ return toast('终端组件加载失败', true); }
  const sshMode = opts.mode === 'ssh';
  termViewShow();
  termSeq++;
  const s = {
    id: termSeq, name: name || '', server: opts.server || termTarget,
    hostID: opts.hostID || '', mode: sshMode ? 'ssh' : 'term',
    proto: sshMode ? 'fanout-ssh' : 'fanout-term',
    wsPath: sshMode ? 'api/ssh/ws' : 'api/term/ws',
    token: (resume && resume.token) || '', enc: new TextEncoder(),
    ws: null, term: null, fit: null, box: null, state: '',
    closed: false, over: false, tries: 0, timer: 0, tick: 0, lastRx: Date.now(), mod: null, fitT: 0,
    touch: null, fling: null, flingRaf: 0, vvDirty: false,
    imeComposing: false, imeConfirmEnter: false, imeBase: null, imeHandled: false, imeTimer: 0, wheeling: false,
    boot: !!(resume && resume.reload),
  };
  // 刷新页面后接回：只试几次
  if(s.boot) s.tries = TERM_MAX_TRIES - 3;
  termTabs.push(s);
  termActivate(s);
  termSave();
  termTabsRender();
  s.tick = setInterval(() => termWake(s), 15000);
  if(s.token) termConnect(s, termResumeProtocols(s.token, s.proto), true);
  else termConnect(s, termProtocols(ticket, s.proto), false);
  return s;
}

// 已连着同一台就拿回那个标签（普通终端看 server，SSH 看机器 id）
function termFindTab(mode, key, hostID){
  if(!key && !hostID) return null;
  // 已结束（退出 / 断开）的标签不算：再点就新开，不切回一个死掉的标签
  return termTabs.find(s => s.mode === (mode || 'term') && !s.closed && !s.over
    && (hostID ? s.hostID === hostID : s.server === key)) || null;
}

// 给这个标签建容器与 xterm（只在它当前台、容器可见时才能量尺寸）
function termBuild(s){
  const small = (typeof window !== 'undefined' && window.innerWidth < 600);
  const term = new Terminal({cursorBlink: true, fontSize: small ? 12 : 14, scrollback: 5000,
    fontFamily: 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace', theme: {background: '#0b0e12'}});
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(s.box);
  s.term = term;
  s.fit = fit;
  try{ fit.fit(); }catch(e){}
  term.onData(d => termInput(s, d));
  // 电脑上：鼠标选中即复制；Ctrl+Shift+C 复制选区（Ctrl+C 仍是中断）
  if(term.attachCustomKeyEventHandler) term.attachCustomKeyEventHandler(e => termKeyEvent(s, e));
  s.onUp = e => { if(e.pointerType === 'mouse' && e.button === 0 && termSelection(s)) termCopySel(s); };
  if(s.box && s.box.addEventListener) s.box.addEventListener('pointerup', s.onUp);
  term.onResize(sz => { if(s.ws && s.ws.readyState === 1) s.ws.send(JSON.stringify({t: 'resize', cols: sz.cols, rows: sz.rows})); });
}

// 让这个标签当前台：容器显出来、refit 重画、焦点给它。其他标签只是藏起来，连接不断。
function termActivate(s, focus){
  if(!s || s.closed) return;
  const prev = termSess;
  if(prev && prev !== s) termPause(prev);
  termSess = s;
  const box = $('#termBox');
  if(box && box.hidden) box.hidden = false;
  if(!s.box){
    const cell = document.createElement('div');
    cell.className = 'termhost';
    if(box && box.appendChild) box.appendChild(cell);
    s.box = cell;
  }
  termTabs.forEach(x => { if(x.box) x.box.hidden = x !== s; });
  if(!s.term) termBuild(s);
  // 输入监听只挂一次：反复切换不能叠出一堆 handler
  if(!s.touchBox) termTouchBind(s, box, true);
  if(!s.imeL) termImeBind(s, true);
  termWatchViewport(true);
  termTitle(s);
  termSyncMods();
  termTabsRender();
  try{ s.fit.fit(); }catch(e){}
  try{ s.term.refresh(0, Math.max(0, s.term.rows - 1)); }catch(e){}
  if(s.ws && s.ws.readyState === 1){
    try{ s.ws.send(JSON.stringify({t: 'resize', cols: s.term.cols, rows: s.term.rows})); }catch(e){}
  }
  if(focus !== false) setTimeout(() => { try{ if(termSess === s) s.term.focus(); }catch(e){} }, 30);
  termFloatSync();
}

// 切走的标签：解绑输入、收键盘、停惯性；会话本身不动
function termPause(s){
  if(!s) return;
  const box = $('#termBox');
  termTouchBind(s, box, false);
  termImeBind(s, false);
  termFlingStop(s);
  s.mod = null;
  try{ s.term && s.term.blur(); }catch(e){}
  if(s.box) s.box.hidden = true;
}

// 顶栏跟着当前会话走：名字、SSH 标记、状态
function termTitle(s){
  const n = $('#tvName');
  if(n) n.textContent = (s && s.name) || '';
  const m = $('#tvMode');
  if(m) m.hidden = !s || s.mode !== 'ssh';
  const st = $('#tvState');
  if(st) st.textContent = (s && s.state) || '';
  if(termCmdsOpen()) termCmdsRender(); // 「发送加入命令」只在 SSH 标签里有
}

function termDrop(ws){
  if(!ws) return;
  ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
  try{ ws.close(); }catch(e){}
}

function termConnect(s, protos, resuming, renew){
  termDrop(s.ws);
  s.ws = null;
  termState(resuming || renew ? '重连中' : '连接中', s);
  let ws;
  try{ ws = new WebSocket(termWSURL(s.term.cols, s.term.rows, s.wsPath), protos); }
  catch(e){ return termRetry(s); }
  ws.binaryType = 'arraybuffer';
  s.ws = ws;
  // 续连时服务端先升级再找会话 / 连子机：握手成功不算连上，收到第一帧才清零退避、清屏（v1.7.13）
  let fresh = true;
  ws.onopen = () => {
    if(s.ws !== ws) return;
    s.lastRx = Date.now();
    if(!resuming){ s.tries = 0; termState('', s); }
    if(termSess === s) try{ s.term.focus(); }catch(e){}
  };
  ws.onmessage = ev => {
    if(s.ws !== ws) return;
    s.lastRx = Date.now();
    const c0 = typeof ev.data === 'string' ? termCtl(ev.data) : null;
    if(fresh && !(c0 && termCtlMsg(ev.data))){
      fresh = false;
      s.tries = 0;
      termState('', s);
      // 续连：服务端先回放最近输出，清屏后照着重画
      if(resuming) try{ s.term.reset(); }catch(e){}
    }
    if(typeof ev.data === 'string'){
      const c = termCtl(ev.data);
      if(c && c.t === 'sess' && c.id){ s.token = c.id; termSave(); return; }
      // v1.7.24：续连时对面刚重启过（被控 / 面板更新），旧会话没了：同一标签直接开新会话
      if(c && c.t === 'gone' && c.new && resuming && s.mode === 'term' && !s.boot){
        termDrop(ws);
        s.ws = null;
        termRenew(s);
        return;
      }
      const m = termCtlMsg(ev.data);
      if(m){
        s.over = true;
        termForget();
        termState(m, s);
        // 刷新页面接回时，会话早就不在了：这个标签直接拿掉
        if(s.boot){
          s.boot = false;
          termDropTab(s, false);
          return;
        }
        if(m !== '已退出' && m !== '已断开') toast(m, true);
      }
      return;
    }
    s.term.write(new Uint8Array(ev.data));
  };
  ws.onclose = () => {
    if(s.ws !== ws || s.closed) return;
    s.ws = null;
    if(s.over || !s.token) return termEnd(s);
    termRetry(s);
  };
}

// 换一张票据在同一个标签里开新会话（旧输出留着）；票据拿不到就按已断开收尾。
async function termRenew(s){
  if(!s || s.closed || s.renewing) return;
  s.renewing = true;
  s.token = '';
  termSave();
  termState('重连中', s);
  let d;
  try{ d = await postJSON('/api/term/ticket', {server: s.server}, 'local'); }
  catch(e){ d = null; }
  s.renewing = false;
  if(s.closed) return;
  if(!d || d.error || d.need_unlock || !d.ticket) return termEnd(s);
  s.tries = 0;
  try{ s.term.write('\r\n'); }catch(e){}
  termConnect(s, termProtocols(d.ticket, s.proto), false, true);
}

function termEnd(s){
  s.over = true;
  clearTimeout(s.timer);
  termForget();
  const st = s.state;
  if(!st || st === '连接中' || st === '重连中') termState('已断开', s);
  try{ s.term.write('\r\n\x1b[90m[已断开]\x1b[0m\r\n'); }catch(e){}
}

function termRetry(s){
  if(!s || s.closed || s.over) return;
  if(s.tries >= TERM_MAX_TRIES) return termEnd(s);
  termState('重连中', s);
  clearTimeout(s.timer);
  s.timer = 0;
  if(termHidden()) return; // 回到前台再连
  const d = TERM_BACKOFF[Math.min(s.tries, TERM_BACKOFF.length - 1)];
  s.tries++;
  s.timer = setTimeout(() => {
    s.timer = 0;
    if(!s.closed && !s.over && !s.ws) termConnect(s, termResumeProtocols(s.token, s.proto), true);
  }, d);
}

// 回到前台 / 网络恢复 / 定时检查：所有标签里连接没了或僵了的马上续连（后台的也接着保活）
function termWake(one){
  const list = one ? [one] : termTabs.slice();
  list.forEach(s => termWakeOne(s));
}

function termWakeOne(s){
  if(!s || s.closed || s.over || !s.token || termHidden()) return;
  if(s.ws && s.ws.readyState === 0) return;
  if(s.ws && s.ws.readyState === 1 && Date.now() - s.lastRx < TERM_STALE) return;
  if(!s.ws && s.timer) return; // 已在退避等待
  clearTimeout(s.timer);
  s.timer = 0;
  termConnect(s, termResumeProtocols(s.token, s.proto), true);
}

function termOnVisible(){
  if(termHidden()) return;
  termTabs.forEach(s => {
    if(s.timer){ clearTimeout(s.timer); s.timer = 0; }
  });
  termWake();
}

// 点关闭：真关，服务端杀掉这个会话；连接不在就另开一条去关
function termKill(s){
  if(!s || !s.token) return;
  let ws;
  try{ ws = new WebSocket(termWSURL(80, 24, s.wsPath), termResumeProtocols(s.token, s.proto)); }catch(e){ return; }
  ws.onopen = () => { try{ ws.send(JSON.stringify({t: 'close'})); }catch(e){} };
  ws.onmessage = ev => { if(typeof ev.data === 'string') try{ ws.close(); }catch(e){} };
  ws.onerror = () => {};
}

// 顶栏「关闭」：只关当前这一个标签，接着切到旁边的
function termCloseTab(s){
  termCmdsClose();
  if(s) termDropTab(s, true);
}

// 拿掉一个标签（kill = 通知服务端把会话也关掉）
function termDropTab(s, kill){
  const i = termTabs.indexOf(s);
  if(i < 0) return;
  termTabs.splice(i, 1);
  const wasActive = termSess === s;
  s.closed = true;
  clearTimeout(s.timer);
  clearInterval(s.tick);
  clearTimeout(s.fitT);
  if(kill && s.token && !s.over){
    if(s.ws && s.ws.readyState === 1){
      try{ s.ws.send(JSON.stringify({t: 'close'})); }catch(e){}
    }else termKill(s);
  }
  termDrop(s.ws);
  s.ws = null;
  const box = $('#termBox');
  termTouchBind(s, box, false);
  termImeBind(s, false);
  termFlingStop(s);
  if(s.box && s.box.remove) try{ s.box.remove(); }catch(e){}
  s.box = null;
  try{ s.term && s.term.dispose(); }catch(e){}
  s.term = null;
  if(wasActive) termSess = null;
  termSave();
  termTabsRender();
  if(!termTabs.length) return termViewHide();
  if(wasActive) termActivate(termTabs[Math.min(i, termTabs.length - 1)], true);
}

// 全部关掉（离开终端工作区）
function termClose(){
  termTabs.slice().forEach(s => termDropTab(s, true));
  termViewHide();
}

// 展开 / 收起：收起只是藏起来，所有会话继续在后台连着
function termViewShow(){
  const v = $('#termView');
  if(v) v.hidden = false;
  termCoverModals(true);
  termLockPage(true);
  termVVMax = 0;
  termFitView();
  termFloatSync();
}

function termViewHide(){
  const v = $('#termView');
  if(v) v.hidden = true;
  termLockPage(false);
  termCoverModals(false);
  termWatchViewport(false);
  termCloseSheets();
  termFloatSync();
}

// 收起终端回到面板：会话都留着，右下角浮出「终端」按钮点回来
function termCollapse(){
  termCmdsClose();
  if(!termTabs.length) return termClose();
  termViewHide();
}

function termReopen(){
  if(!termTabs.length) return;
  termViewShow();
  termActivate(termSess || termTabs[0], true);
}

// 已连着同一台机器（SSH 看机器 id）：列表上标「已连接」、给「切回」
function termOnline(mode, hostID){
  if(!hostID) return null;
  return termTabs.find(s => s.mode === (mode || 'ssh') && s.hostID === hostID && !s.over && !s.closed) || null;
}

// 标签条：每台一个，点一下切过去，✕ 只关这个；SSH 模式带「＋」去 SSH 列表再连一台
function termTabChipHTML(s){
  const on = s === termSess ? ' on' : '';
  return '<button type="button" class="termtab' + on + '" data-termtab="' + s.id + '" title="' + esc(s.name || '终端') + '">'
    + (s.mode === 'ssh' ? '<span class="ttk">SSH</span>' : '')
    + '<span class="ttn">' + esc(s.name || '终端') + '</span>'
    + '<span class="ttx" data-termtabx="' + s.id + '" title="关闭这个">✕</span></button>';
}

function termTabsRender(){
  const bar = $('#tvTabs');
  if(!bar) return;
  const show = termTabs.length > 0;
  bar.hidden = !show;
  bar.innerHTML = show
    ? termTabs.map(termTabChipHTML).join('')
      + '<button type="button" class="termtab add" data-termadd="1" title="再连一台">＋</button>'
    : '';
  termFloatSync();
  // SSH 机器列表 / 新终端选择器开着的话，把「已连接」跟着刷新
  if(typeof renderSSHBox === 'function' && typeof sshHosts !== 'undefined'){
    const box = $('#sshbox');
    if(box && box.classList && box.classList.contains('open')) renderSSHBox();
  }
  const pk = $('#termpick');
  if(pk && pk.classList && pk.classList.contains('open')) termPickRender();
}

/* ---- 新终端选择器（v1.7.23）：VPS（本机 + 面板管理的子机）与 SSH 两组，
   选哪个都新开一个标签（已连着的另给「切回」）。标签条「＋」、SSH 页都用这一套。 ---- */
function termPickCount(kind, id){
  return termTabs.filter(s => !s.closed && !s.over && (kind === 'ssh'
    ? s.mode === 'ssh' && s.hostID === id : s.mode === 'term' && s.server === id)).length;
}

function termPickRow(kind, id, name, sub, ok){
  const n = termPickCount(kind, id);
  const a = ' data-tpk="' + kind + '" data-tpid="' + esc(id) + '"';
  return '<div class="tprow"><span class="dot' + (ok ? ' up' : '') + '"></span>'
    + '<span class="tpn"><b>' + esc(name) + '</b>' + (sub ? '<small>' + esc(sub) + '</small>' : '') + '</span>'
    + (n ? '<span class="badge ok">已连 ' + n + '</span>' : '')
    + (n ? '<button data-tpgo="1"' + a + '>切回</button>' : '')
    + '<button class="primary" data-tpnew="1"' + a + (ok ? '' : ' disabled') + '>' + (n ? '新开' : '连接') + '</button></div>';
}

function termPickVpsHTML(){
  const list = (typeof srvList !== 'undefined' && Array.isArray(srvList)) ? srvList : [];
  return list.map(s => {
    const on = !!(s.info && s.info.terminal);
    const sub = !s.online ? '离线' : (on ? '' : '终端未开');
    return termPickRow('vps', s.id, s.name || s.id, sub, !!s.online && on);
  }).join('') || '<div class="dim">无</div>';
}

function termPickSshHTML(){
  const list = (typeof sshHosts !== 'undefined' && Array.isArray(sshHosts)) ? sshHosts : [];
  return list.map(h => termPickRow('ssh', h.id, h.name || h.host, h.user + '@' + h.host + ':' + h.port, true)).join('')
    || '<div class="dim">无</div>';
}

function termPickRender(){
  const v = $('#tpVps'), h = $('#tpSsh');
  if(v) v.innerHTML = termPickVpsHTML();
  if(h) h.innerHTML = termPickSshHTML();
}

async function openTermPick(){
  if(typeof requireUnlock === 'function' && !(await requireUnlock())) return;
  termPickRender();
  openModal('termpick');
  const jobs = [];
  if(typeof loadServers === 'function') jobs.push(loadServers());
  if(typeof loadSSH === 'function') jobs.push(loadSSH());
  try{ await Promise.all(jobs); }catch(e){}
  termPickRender();
}

// 选了一台：新开（同一台也再开一个）/ 切回已连着的那个
function termPickGo(kind, id, fresh){
  if(!id) return;
  if(typeof closeModal === 'function'){ closeModal('termpick'); }
  if(!fresh){
    const s = kind === 'ssh' ? termOnline('ssh', id) : termFindTab('term', id);
    if(s){ termReopen(); termActivate(s, true); return; }
  }
  if(kind === 'ssh'){ if(typeof sshConnect === 'function') sshConnect(id); }
  else openTermAuth(id, true);
}

function termFloatSync(){
  const f = $('#termFloat');
  if(!f) return;
  const v = $('#termView');
  const on = !!v && !!v.hidden && termTabs.length > 0;
  f.hidden = !on;
  const n = $('#termFloatN');
  if(n) n.textContent = termTabs.length > 1 ? String(termTabs.length) : '';
}

// 从 VPS 弹窗等处开终端：开着的弹窗先藏起来（不关），关终端后原样回来，不会先跳回上一级
function termCoverModals(on){
  if(typeof document === 'undefined' || !document.querySelectorAll) return;
  const list = document.querySelectorAll(on ? '.modal.open' : '.modal.underterm');
  for(const m of Array.from(list || [])) m.classList[on ? 'add' : 'remove']('underterm');
}

// 终端打开时锁住后面的页面：html / body 都不滚，回到原来的滚动位置
var termPageY = 0;
function termLockPage(on){
  const b = document.body, h = document.documentElement;
  if(on){
    if(!b.classList.contains('termopen')) termPageY = (typeof window !== 'undefined' && window.scrollY) || 0;
    b.classList.add('termopen');
    if(h && h.classList) h.classList.add('termopen');
  }else{
    const was = b.classList.contains('termopen');
    b.classList.remove('termopen');
    if(h && h.classList) h.classList.remove('termopen');
    if(was && termPageY && typeof window !== 'undefined' && window.scrollTo) try{ window.scrollTo(0, termPageY); }catch(e){}
  }
}

// 页面被系统回收后重新加载：把所有标签都接回去（已经不在了的自动拿掉）
async function termResumeSaved(){
  if(termTabs.length) return;
  const st = termStore();
  if(!st) return;
  let d = null;
  try{ d = JSON.parse(st.getItem(TERM_SAVE) || 'null'); }catch(e){}
  if(!d) return;
  const list = Array.isArray(d.tabs) && d.tabs.length ? d.tabs : (d.token ? [d] : []);
  if(!list.length) return;
  let active = null;
  for(const t of list){
    if(!t || !t.token) continue;
    const s = await openTerm('', t.name || srvName(t.server || 'local'), {token: t.token, reload: true},
      {mode: t.mode === 'ssh' ? 'ssh' : 'term', server: t.server || 'local', hostID: t.host || ''});
    if(s && t.token === d.token) active = s;
  }
  if(active && !active.closed) termActivate(active, false);
}

/* ---- 终端下方快捷键栏（v1.7.6）----
   按键组合与默认顺序参考 CloudSSH（Apache-2.0，© TanXin / newbietan，
   https://github.com/newbietan/CloudSSH）的移动端快捷键栏，代码为本项目自写。
   Ctrl / Alt 是一次性锁定：按一下亮起，作用于下一个键（含软键盘输入），用完熄灭。 */
var TERM_BAR = [
  ['escape', 'k', 'Esc'], ['tab', 'k', 'Tab'], ['ctrl', 'm', 'Ctrl'], ['alt', 'm', 'Alt'],
  ['copy', 'a', '复制'], ['paste', 'a', '粘贴'], ['cmds', 'a', '常用命令'],
  ['left', 'k', '←'], ['up', 'k', '↑'], ['down', 'k', '↓'], ['right', 'k', '→'],
  ['home', 'k', 'Home'], ['end', 'k', 'End'], ['pgup', 'k', 'PgUp'], ['pgdn', 'k', 'PgDn'],
  ['/', 't', '/'], ['-', 't', '-'], ['_', 't', '_'], ['|', 't', '|'], ['~', 't', '~'],
];
var TERM_CURSOR = {up: 'A', down: 'B', right: 'C', left: 'D', home: 'H', end: 'F'};
var TERM_TILDE = {pgup: '5', pgdn: '6'};
var TERM_MODCODE = {ctrl: 5, alt: 3};

function termBarHTML(){
  return TERM_BAR.map(b => '<button type="button" data-tk="' + esc(b[0]) + '"' +
    (b[1] === 'm' ? ' aria-pressed="false"' : '') + '>' + esc(b[2]) + '</button>').join('');
}

// 功能键的转义序列：方向键 / Home / End 随 xterm 的 application cursor mode 变（vim、less 里要 \x1bO?）
function termKeySeq(k, appCursor, mod){
  const code = mod ? TERM_MODCODE[mod] : 0;
  if(k === 'escape') return mod === 'alt' ? '\x1b\x1b' : '\x1b';
  if(k === 'tab') return '\t';
  if(TERM_TILDE[k]) return code ? '\x1b[' + TERM_TILDE[k] + ';' + code + '~' : '\x1b[' + TERM_TILDE[k] + '~';
  const f = TERM_CURSOR[k];
  if(!f) return '';
  if(code) return '\x1b[1;' + code + f;
  return (appCursor ? '\x1bO' : '\x1b[') + f;
}

// 把锁定的 Ctrl / Alt 套到一段输入上（照搬 CloudSSH applyMobileModifier：返回 {data, consumed}）
function termApplyMod(d, mod){
  if(!mod || !d) return {data: d, consumed: false};
  if(mod === 'alt') return {data: '\x1b' + d, consumed: true};
  if(d.length !== 1) return {data: d, consumed: true};
  if(d === ' ') return {data: '\x00', consumed: true};
  const c0 = d.charCodeAt(0);
  const c = c0 >= 97 && c0 <= 122 ? c0 - 32 : c0;
  if(c >= 64 && c <= 95) return {data: String.fromCharCode(c & 0x1f), consumed: true};
  if(d === '?') return {data: '\x7f', consumed: true};
  return {data: d, consumed: true};
}

// 只认 xterm 的焦点报告（同 CloudSSH isTerminalFocusReport）
function termIsReport(d){
  return d === '\x1b[I' || d === '\x1b[O';
}

function termSend(s, d){
  if(!s || !d || !s.ws || s.ws.readyState !== 1) return false;
  s.ws.send(s.enc.encode(d));
  return true;
}

/* 标准 SSH 会话的顶栏「发送加入命令」（v1.7.21）：
   生成一条一次有效的主面板反向加入命令，确认后直接写进当前 SSH 会话执行。 */
async function termSendJoin(){
  const s = termSess;
  if(!s || s.mode !== 'ssh') return;
  let u;
  try{ u = await postJSON('/api/servers/join/urls', {origin: (typeof location !== 'undefined' && location.origin) || ''}, 'local'); }
  catch(e){ u = {error: '请求失败'}; }
  if(u && u.need_unlock){ unlockReset(); if(await requireUnlock()) return termSendJoin(); return; }
  if(!u || u.error || !Array.isArray(u.urls) || !u.urls.length) return toast((u && u.error) || '没有可用的主面板地址', true);
  let g;
  try{ g = await postJSON('/api/servers/join', {urls: u.urls}, 'local'); }
  catch(e){ g = {error: '请求失败'}; }
  if(g && g.need_unlock){ unlockReset(); if(await requireUnlock()) return termSendJoin(); return; }
  if(!g || g.error || !g.cmd) return toast((g && g.error) || '生成命令失败', true);
  if(!(await confirmBox('在这台 SSH 机器上执行加入命令？\n一次有效，1 小时内；执行后它会出现在 VPS 列表里。'))) return;
  if(!termSend(s, g.cmd + '\r')) return toast('终端没连上，稍后再试', true);
  toast('已发送');
  try{ s.term.focus(); }catch(e){}
}

// 键盘 / 软键盘 / 粘贴进来的数据都走这里（term.onData → WebSocket 前的唯一出口）
// v1.7.16 起照搬 CloudSSH（terminal.ts onData + processTerminalInput）：
//   焦点报告和我们自己滑动时派发的滚轮不改写、不吃锁定；其余任何输入都吃掉锁定（单字符才改写）。
function termInput(s, d){
  if(typeof d !== 'string') return;
  const focus = termIsReport(d);
  if(s.imeBase !== null && d && !focus) s.imeHandled = true;
  const r = termApplyMod(d, focus || s.wheeling ? null : s.mod);
  if(r.consumed) termSetMod(s, null);
  if(r.data) termSend(s, r.data);
}

// 同 CloudSSH isIOSLike
function termIsIOS(nav){
  nav = nav || (typeof navigator !== 'undefined' ? navigator : null);
  if(!nav) return false;
  const ua = nav.userAgent || '';
  const pf = (nav.userAgentData && nav.userAgentData.platform) || nav.platform || '';
  if(/iPad|iPhone|iPod/.test(ua) || /^(iOS|iPadOS|iPhone|iPad|iPod)$/i.test(pf)) return true;
  return (pf === 'MacIntel' || pf === 'macOS' || /\bMacintosh\b/.test(ua)) && (nav.maxTouchPoints || 0) > 1;
}

// 同 CloudSSH diffTextareaInput：iOS 中文输入法在 keyup 前才写进 textarea 的标点 / 空格
function termTaDiff(a, b){
  if(a === b) return '';
  let i = 0;
  while(i < a.length && i < b.length && a.charCodeAt(i) === b.charCodeAt(i)) i++;
  return '\x7f'.repeat(a.length - i) + b.slice(i);
}

// 同 CloudSSH：关掉隐藏 textarea 的自动纠错 / 补全 / 大写 / 拼写检查，回车键显示为回车
function termImeAttrs(ta){
  if(!ta || !ta.setAttribute) return;
  ta.setAttribute('enterkeyhint', 'enter');
  ta.setAttribute('autocapitalize', 'off');
  ta.setAttribute('autocomplete', 'off');
  ta.setAttribute('autocorrect', 'off');
  try{ ta.spellcheck = false; }catch(e){}
}

function termImePendingClear(s){
  if(s.imeTimer){ clearTimeout(s.imeTimer); s.imeTimer = 0; }
  s.imeBase = null;
  s.imeHandled = false;
}

// 同 CloudSSH installIMEHandlers：各平台都记组字状态（给回车用）；只有 iOS 才挂 229 keyup 兜底
function termImeBind(s, on, ios){
  let ta = null;
  try{ ta = s.term.textarea; }catch(e){}
  if(!ta || !ta.addEventListener) return;
  if(ios === undefined) ios = termIsIOS();
  if(on){
    termImeAttrs(ta);
    s.imeTa = ta;
    s.imeL = {
      compositionstart: () => { s.imeComposing = true; termImePendingClear(s); },
      compositionend: () => { s.imeComposing = false; termImePendingClear(s); },
      blur: () => {
        s.imeComposing = false; s.imeConfirmEnter = false; termImePendingClear(s);
        termViewportLater(); // 收起键盘后系统可能先缩 / 后放 visualViewport：稍后再量一次
      },
    };
    if(ios){
      s.imeL.keydown = e => {
        if(s.imeComposing || e.isComposing){ termImePendingClear(s); return; }
        if(e.keyCode !== 229) return;
        if(s.imeBase === null){ s.imeBase = ta.value; s.imeHandled = false; }
      };
      s.imeL.keyup = e => {
        if(s.imeComposing || e.isComposing){ termImePendingClear(s); return; }
        if(s.imeBase === null) return;
        if(s.imeTimer) clearTimeout(s.imeTimer);
        s.imeTimer = setTimeout(() => {
          s.imeTimer = 0;
          if(!s.imeComposing && !s.imeHandled && s.imeBase !== null){
            const d = termTaDiff(s.imeBase, ta.value);
            if(d) termSendInput(s, d);
          }
          termImePendingClear(s);
        }, 0);
      };
    }
    Object.keys(s.imeL).forEach(t => ta.addEventListener(t, s.imeL[t], true));
  }else if(s.imeL && ta.removeEventListener){
    Object.keys(s.imeL).forEach(t => ta.removeEventListener(t, s.imeL[t], true));
    s.imeL = null;
    termImePendingClear(s);
  }
}

// 同 CloudSSH sendInput：快捷键 / 补发的输入走和键盘同一条管线，再把焦点还给终端
function termSendInput(s, d){
  if(!s || !d) return false;
  termInput(s, d);
  try{ s.term.focus(); }catch(e){}
  return true;
}

function termSetMod(s, m){
  if(!s) return;
  s.mod = m || null;
  termSyncMods();
}

function termSyncMods(){
  const s = termSess, m = s ? s.mod : null;
  document.querySelectorAll('#termKeys [data-tk]').forEach(b => {
    const on = b.dataset.tk === m;
    b.classList.toggle('on', on);
    if(b.setAttribute) b.setAttribute('aria-pressed', String(on));
  });
}

function termAppCursor(term){
  try{ return !!(term.modes && term.modes.applicationCursorKeysMode); }catch(e){ return false; }
}

// 同 CloudSSH mobile-terminal.ts 的工具栏 click：按钮照常拿焦点，处理完再 term.focus()
function termPress(k){
  const s = termSess;
  const b = TERM_BAR.find(x => x[0] === k);
  if(!s || !b) return;
  if(b[1] === 'm'){
    termSetMod(s, s.mod === k ? null : k);
    try{ s.term.focus(); }catch(e){}
    return;
  }
  if(b[1] === 'a'){
    if(k === 'copy') return termCopyAction();
    if(k === 'paste') return termPaste();
    if(k === 'cmds') return termCmdsToggle();
    return;
  }
  if(b[1] === 'k'){
    const d = termKeySeq(k, termAppCursor(s.term), s.mod);
    termSetMod(s, null);
    termSendInput(s, d);
  }else termSendInput(s, k);
}

function termHideKbd(){
  const s = termSess;
  try{ if(s) s.term.blur(); }catch(e){}
  try{
    const a = document.activeElement;
    if(a && a.blur && a !== document.body) a.blur();
  }catch(e){}
}

/* ---- 常用命令（v1.7.25，替换原「收起键盘」）----
   点一条就写进当前终端并回车执行；自己加的命令 / 隐藏的内置命令存在面板（api/term/cmds），换设备一样。
   SSH 标签里顶上多一条「发送加入命令」（原顶栏按钮）。不碰上面的按键 / 输入管线：执行走 termSendInput。 */
var TERM_SUDO = '$( [ "$(id -u)" = 0 ] || echo sudo )';
var TERM_CMDS = [
  ['root', '切换root', 'sudo -i'],
  ['sbup', '更新脚本', ''], // 命令随地址变：termSbUpdCmd
  ['update', '系统更新', '( S=' + TERM_SUDO + '; if command -v apt-get >/dev/null 2>&1; then $S apt-get update && $S env DEBIAN_FRONTEND=noninteractive apt-get -y upgrade; ' +
    'elif command -v dnf >/dev/null 2>&1; then $S dnf -y upgrade; elif command -v yum >/dev/null 2>&1; then $S yum -y update; ' +
    'elif command -v apk >/dev/null 2>&1; then $S apk update && $S apk upgrade; elif command -v pacman >/dev/null 2>&1; then $S pacman -Syu --noconfirm; ' +
    'else echo "未识别的包管理器"; fi )'],
  ['sys', '系统信息', 'uname -a; head -4 /etc/os-release 2>/dev/null; uptime'],
  ['cpu', '查看CPU', "lscpu 2>/dev/null | grep -E '^(Model name|CPU\\(s\\)|Thread|Core|Socket|CPU max MHz)'; top -bn1 | head -15"],
  ['mem', '查看内存', 'free -h'],
  ['disk', '磁盘', 'df -h'],
  ['top', '进程', 'command -v htop >/dev/null 2>&1 && htop || top'],
  ['ports', '监听端口', 'ss -tunlp 2>/dev/null || netstat -tunlp'],
  ['ip', '公网IP', 'curl -s4m5 ip.sb; curl -s6m5 ip.sb'],
  ['sb', '运行脚本', 'sb'],
  ['sbst', 'sing-box状态', 'systemctl status sing-box --no-pager'],
  ['sbre', '重启sing-box', TERM_SUDO + ' systemctl restart sing-box && systemctl status sing-box --no-pager | head -5'],
  ['log', '系统日志', 'journalctl -n 50 --no-pager'],
  ['clear', '清屏', 'clear'],
];
/* 更新脚本（v1.7.26）：sb update-all 一键更新主脚本、流量统计、辅助脚本、面板 / 被控（重启推迟到最后，
   在面板 / 被控终端里 3 秒后在服务外重启）。地址可在编辑里改（存面板 sb_url，空 = 默认）。
   本机 sb 太旧（不认 update-all）就先从地址下载新脚本来跑；sudo 会丢 FANOUT_TERM*，显式带上。 */
var TERM_SB_URL = 'https://raw.githubusercontent.com/hyp3699/sssssssssssiiii/refs/heads/main/scripts/sing-box-08.sh';
var TERM_SB_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~%\/+=,@:-]*)?(\?[A-Za-z0-9._~%\/+=,@:-]*)?$/;
function termSbUrlOK(u){ return !u || (u.length <= 500 && TERM_SB_URL_RE.test(u)); }
function termSbUpdCmd(url){
  const u = url && termSbUrlOK(url) ? url : TERM_SB_URL;
  const run = '$S env FANOUT_TERM="$FANOUT_TERM" FANOUT_TERM_UNIT="$FANOUT_TERM_UNIT" bash';
  return "( S=" + TERM_SUDO + "; U='" + u + "'; if grep -q sb_update_all /etc/sing-box/sb.sh 2>/dev/null; then " + run + ' /etc/sing-box/sb.sh update-all --url "$U"; ' +
    'else F=$(mktemp) && curl -fsSL "$U" -o "$F" && grep -q sb_update_all "$F" && ' + run + ' "$F" update-all --url "$U" || echo "脚本下载失败或版本太旧：$U"; rm -f "$F"; fi )';
}
var TERM_CMDS_LS = 'fanout.termcmds';
var termCmdsData = null;
var termCmdsEditing = false;

function termCmdsOpen(){
  const c = $('#termCmds');
  return !!(c && !c.hidden);
}

function termCmdsNorm(d){
  return {hide: Array.isArray(d && d.hide) ? d.hide.filter(x => typeof x === 'string') : [],
    cmds: Array.isArray(d && d.cmds) ? d.cmds.filter(x => x && typeof x.cmd === 'string' && x.cmd).map(x => ({name: String(x.name || x.cmd), cmd: x.cmd})) : [],
    sb_url: d && typeof d.sb_url === 'string' && termSbUrlOK(d.sb_url) ? d.sb_url : ''};
}

function termCmdsLS(){
  try{ return typeof localStorage !== 'undefined' ? localStorage : null; }catch(e){ return null; }
}

function termCmdsCache(d){
  const st = termCmdsLS();
  try{ if(st) st.setItem(TERM_CMDS_LS, JSON.stringify(d)); }catch(e){}
}

// 先用本地缓存马上画，再拿面板上的
async function termCmdsLoad(){
  if(!termCmdsData){
    const st = termCmdsLS();
    let c = null;
    try{ c = st ? JSON.parse(st.getItem(TERM_CMDS_LS) || 'null') : null; }catch(e){}
    termCmdsData = termCmdsNorm(c);
  }
  try{
    const r = await fetch('api/term/cmds', {credentials: 'same-origin'});
    const d = await r.json().catch(() => null);
    if(r.ok && d && !d.error && (Array.isArray(d.cmds) || Array.isArray(d.hide))){
      termCmdsData = termCmdsNorm(d);
      termCmdsCache(termCmdsData);
      if(termCmdsOpen()) termCmdsRender();
    }
  }catch(e){}
}

async function termCmdsSave(){
  const d = termCmdsData;
  termCmdsCache(d);
  termCmdsRender();
  const r = await postJSON('/api/term/cmds', d, 'local');
  if(r && r.need_unlock){ if(typeof unlockReset === 'function') unlockReset(); if(typeof requireUnlock === 'function' && await requireUnlock()) return termCmdsSave(); }
  if(!r || r.error){ toast((r && r.error) || '保存失败', true); return termCmdsLoad(); }
  termCmdsData = termCmdsNorm(r);
  termCmdsCache(termCmdsData);
  termCmdsRender();
}

// 当前要显示的条目：[key, 名称, 命令, 是否已隐藏]
function termCmdItems(edit){
  const s = termSess, d = termCmdsData || {hide: [], cmds: []};
  const out = [];
  if(!edit && s && s.mode === 'ssh') out.push(['join', '发送加入命令', '', false]);
  TERM_CMDS.forEach(b => {
    const hid = d.hide.indexOf(b[0]) >= 0;
    if(edit || !hid) out.push(['b:' + b[0], b[1], b[0] === 'sbup' ? termSbUpdCmd(d.sb_url) : b[2], hid]);
  });
  d.cmds.forEach((c, i) => out.push(['c:' + i, c.name, c.cmd, false]));
  return out;
}

function termCmdsRender(){
  const l = $('#tcmList');
  if(!l) return;
  const ed = termCmdsEditing;
  l.innerHTML = termCmdItems(ed).map(it => {
    const cls = [it[0] === 'join' ? 'join' : '', it[0][0] === 'c' ? 'own' : '', it[3] ? 'off' : ''].filter(Boolean).join(' ');
    const lab = ed && it[0][0] === 'c' ? '✕ ' + it[1] : ed && it[0] === 'b:sbup' ? it[1] + ' ✎' : it[1];
    return '<button type="button" data-tcm="' + esc(it[0]) + '"' + (cls ? ' class="' + cls + '"' : '') +
      ' title="' + esc(it[2] || it[1]) + '">' + esc(lab) + '</button>';
  }).join('');
  const e = $('#tcmEdit');
  if(e){ e.textContent = ed ? '完成' : '编辑'; e.classList.toggle('on', ed); }
}

function termCmdsPlace(){
  const c = $('#termCmds'), k = $('#termKeys');
  if(c && c.style) c.style.bottom = ((k && k.offsetHeight) || 45) + 'px';
}

function termCmdsToggle(){
  if(termCmdsOpen()) return termCmdsClose(true);
  const c = $('#termCmds');
  if(!c || !termSess) return;
  termCmdsEditing = false;
  const a = $('#tcmAdd');
  if(a) a.hidden = true;
  termSbUrlClose();
  if(!termCmdsData) termCmdsData = termCmdsNorm(null);
  termCmdsRender();
  termCmdsPlace();
  c.hidden = false;
  termCmdsLoad();
}

function termCmdsClose(focus){
  const c = $('#termCmds');
  if(!c || c.hidden) return;
  c.hidden = true;
  termCmdsEditing = false;
  if(focus && termSess) try{ termSess.term.focus(); }catch(e){}
}

// 写进终端执行：锁定的 Ctrl / Alt 先清掉，整条 + 回车走和键盘同一条管线，焦点回终端
function termCmdRun(cmd){
  const s = termSess;
  termCmdsClose();
  if(!s || !cmd) return false;
  if(!s.ws || s.ws.readyState !== 1){ toast('终端没连上', true); return false; }
  termSetMod(s, null);
  return termSendInput(s, cmd + '\r');
}

function termCmdTap(key){
  const d = termCmdsData || (termCmdsData = termCmdsNorm(null));
  if(key === 'join'){ termCmdsClose(); return termSendJoin(); }
  const own = key.indexOf('c:') === 0;
  const id = key.slice(2);
  if(termCmdsEditing){
    if(key === 'b:sbup') return termSbUrlOpen();
    if(own){ d.cmds.splice(+id, 1); }
    else{
      const i = d.hide.indexOf(id);
      if(i >= 0) d.hide.splice(i, 1); else d.hide.push(id);
    }
    return termCmdsSave();
  }
  if(own){ const c = d.cmds[+id]; return termCmdRun(c && c.cmd); }
  if(id === 'sbup') return termCmdRun(termSbUpdCmd(d.sb_url));
  const b = TERM_CMDS.find(x => x[0] === id);
  return termCmdRun(b && b[2]);
}

// 编辑里点「更新脚本」：改下载地址（空 = 默认），也能在这里隐藏 / 显示它
function termSbUrlOpen(){
  const w = $('#tcmUrl'), i = $('#tcmUrlIn'), h = $('#tcmUrlHide');
  if(!w) return false;
  const d = termCmdsData || (termCmdsData = termCmdsNorm(null));
  const a = $('#tcmAdd');
  if(a) a.hidden = true;
  if(i){ i.value = d.sb_url || ''; i.placeholder = TERM_SB_URL; }
  if(h) h.textContent = d.hide.indexOf('sbup') >= 0 ? '显示' : '隐藏';
  w.hidden = false;
  setTimeout(() => { try{ i.focus(); }catch(e){} }, 0);
  return true;
}

function termSbUrlClose(){
  const w = $('#tcmUrl');
  if(w) w.hidden = true;
}

function termSbUrlSave(){
  const i = $('#tcmUrlIn');
  let u = String((i && i.value) || '').trim();
  if(u === TERM_SB_URL) u = '';
  if(!termSbUrlOK(u)){ toast('地址只能是一行 https:// 地址，不能含空格、引号或 ; & | $ 等字符', true); return false; }
  const d = termCmdsData || (termCmdsData = termCmdsNorm(null));
  d.sb_url = u;
  termSbUrlClose();
  termCmdsSave();
  return true;
}

function termSbUrlHide(){
  const d = termCmdsData || (termCmdsData = termCmdsNorm(null));
  const i = d.hide.indexOf('sbup');
  if(i >= 0) d.hide.splice(i, 1); else d.hide.push('sbup');
  termSbUrlClose();
  return termCmdsSave();
}

function termCmdAdd(){
  const n = $('#tcmName'), c = $('#tcmCmd');
  const cmd = String((c && c.value) || '').replace(/[\r\n]+/g, ' ').trim();
  if(!cmd){ try{ c.focus(); }catch(e){} return false; }
  const name = String((n && n.value) || '').trim() || cmd.slice(0, 24);
  const d = termCmdsData || (termCmdsData = termCmdsNorm(null));
  d.cmds.push({name: name.slice(0, 24), cmd});
  if(n) n.value = '';
  if(c) c.value = '';
  const a = $('#tcmAdd');
  if(a) a.hidden = true;
  termCmdsSave();
  return true;
}

function termCmdsInit(){
  const c = $('#termCmds');
  if(!c || c.__tcm) return;
  c.__tcm = true;
  // 点弹窗里的按钮不抢焦点（软键盘保持弹起）；输入框照常拿焦点
  const keep = e => { const t = e.target; if(!(t && t.closest && t.closest('input'))) e.preventDefault(); };
  if(c.addEventListener){ c.addEventListener('pointerdown', keep); c.addEventListener('mousedown', keep); }
  const ed = $('#tcmEdit');
  if(ed) ed.onclick = () => { termCmdsEditing = !termCmdsEditing; if(!termCmdsEditing) termSbUrlClose(); termCmdsRender(); };
  const us = $('#tcmUrlSave');
  if(us) us.onclick = termSbUrlSave;
  const uh = $('#tcmUrlHide');
  if(uh) uh.onclick = termSbUrlHide;
  const ui = $('#tcmUrlIn');
  if(ui && ui.addEventListener) ui.addEventListener('keydown', e => { if(e.key === 'Enter' && !e.isComposing){ e.preventDefault(); termSbUrlSave(); } });
  const nw = $('#tcmNew');
  if(nw) nw.onclick = () => {
    const a = $('#tcmAdd');
    if(!a) return;
    termSbUrlClose();
    a.hidden = !a.hidden;
    if(!a.hidden) setTimeout(() => { try{ $('#tcmName').focus(); }catch(e){} }, 0);
  };
  const sv = $('#tcmSave');
  if(sv) sv.onclick = termCmdAdd;
  const ci = $('#tcmCmd');
  if(ci && ci.addEventListener) ci.addEventListener('keydown', e => { if(e.key === 'Enter' && !e.isComposing){ e.preventDefault(); termCmdAdd(); } });
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const b = t.closest('[data-tcm]');
  if(b) return termCmdTap(b.dataset.tcm);
  // 点弹窗外面（终端 / 别的键）就收起
  if(termCmdsOpen() && !t.closest('#termCmds') && !t.closest('[data-tk="cmds"]')) termCmdsClose();
});

/* ---- 复制 ----
   面板多半是 http://IP 打开的，navigator.clipboard 不存在，所以一定要有 execCommand 兜底。 */
function termCopyText(text){
  if(!text) return Promise.resolve(false);
  const legacy = () => {
    let ok = false;
    const prev = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;padding:0;border:0';
    document.body.appendChild(ta);
    try{
      ta.focus();
      ta.select && ta.select();
      ta.setSelectionRange && ta.setSelectionRange(0, text.length);
      ok = !!document.execCommand('copy');
    }catch(e){ ok = false; }
    try{ ta.remove(); }catch(e){}
    try{ if(prev && prev.focus && prev !== document.body) prev.focus(); }catch(e){}
    return ok;
  };
  const cb = typeof navigator !== 'undefined' ? navigator.clipboard : null;
  if(cb && cb.writeText && window.isSecureContext !== false){
    return cb.writeText(text).then(() => true, () => legacy());
  }
  return Promise.resolve(legacy());
}

// 最近的缓冲区转成纯文本（软换行的行接回去，末尾空行去掉）
function termBufferText(term, max){
  const b = term && term.buffer && term.buffer.active;
  if(!b) return '';
  const n = b.length, start = Math.max(0, n - (max || 3000));
  const rows = [];
  for(let i = start; i < n; i++){
    const l = b.getLine(i);
    if(l) rows.push(l);
  }
  const out = [];
  rows.forEach((l, i) => {
    const next = rows[i + 1];
    const t = l.translateToString(!(next && next.isWrapped));
    if(l.isWrapped && out.length) out[out.length - 1] += t;
    else out.push(t);
  });
  while(out.length && !out[out.length - 1].trim()) out.pop();
  return out.join('\n');
}

function termSelection(s){
  try{ return s && s.term.hasSelection && s.term.hasSelection() ? s.term.getSelection() : ''; }catch(e){ return ''; }
}

async function termCopySel(s){
  const t = termSelection(s);
  if(!t) return false;
  const ok = await termCopyText(t);
  toast(ok ? '已复制' : '复制失败', !ok);
  return ok;
}

// 复制键：有选区直接复制；没有选区（手机上很难在终端里选）就打开纯文本视图，长按选或全部复制
async function termCopyAction(){
  const s = termSess;
  if(!s) return;
  if(termSelection(s)){
    if(await termCopySel(s)) try{ s.term.clearSelection(); }catch(e){}
    return;
  }
  termOpenCopy();
}

function termOpenCopy(){
  const s = termSess;
  if(!s) return;
  termHideKbd();
  const ta = $('#tcText');
  ta.value = termBufferText(s.term);
  $('#termCopy').hidden = false;
  setTimeout(() => { try{ ta.scrollTop = ta.scrollHeight; }catch(e){} }, 0);
}

function termCloseCopy(){
  const c = $('#termCopy');
  if(c) c.hidden = true;
  const ta = $('#tcText');
  if(ta) ta.value = '';
}

async function termCopyAll(){
  const ok = await termCopyText($('#tcText').value);
  toast(ok ? '已复制' : '复制失败，请长按选中后复制', !ok);
  if(ok) termCloseCopy();
}

async function termCopyPicked(){
  const ta = $('#tcText');
  const a = ta.selectionStart || 0, b = ta.selectionEnd || 0;
  const t = b > a ? ta.value.slice(a, b) : '';
  if(!t) return toast('先长按选中文字', true);
  const ok = await termCopyText(t);
  toast(ok ? '已复制' : '复制失败，请用系统菜单复制', !ok);
  if(ok) termCloseCopy();
}

/* ---- 粘贴：读剪贴板；读不到（http 下没有剪贴板接口、或被拒）就弹输入框让人手动粘 ---- */
function termPasteText(text){
  const s = termSess;
  if(!s || !text) return false;
  termSetMod(s, null);
  try{ s.term.paste(text); }catch(e){ termSend(s, text); } // paste 会按需加 bracketed paste，再走 onData
  return true;
}

async function termPaste(){
  const s = termSess;
  if(!s) return;
  const cb = typeof navigator !== 'undefined' ? navigator.clipboard : null;
  if(cb && cb.readText){
    try{
      const t = await cb.readText();
      if(t){ termPasteText(t); return; }
    }catch(e){}
  }
  termOpenPaste();
}

function termOpenPaste(){
  $('#tpText').value = '';
  $('#termPaste').hidden = false;
  setTimeout(() => { try{ $('#tpText').focus(); }catch(e){} }, 30);
}

function termClosePaste(){
  const p = $('#termPaste');
  if(p) p.hidden = true;
  const ta = $('#tpText');
  if(ta) ta.value = '';
}

function termPasteSend(){
  const t = $('#tpText').value;
  termClosePaste();
  if(t) termPasteText(t);
  try{ termSess && termSess.term.focus(); }catch(e){}
}

function termPasteCancel(){
  termClosePaste();
  try{ termSess && termSess.term.focus(); }catch(e){}
}

function termCloseSheets(){ termCloseCopy(); termClosePaste(); }

/* ---- 软键盘弹出时：终端整体缩到可视区，快捷键栏贴在键盘正上方 ---- */
/* v1.7.9：没键盘时不写死像素高度，清掉内联样式交给 CSS（position:fixed; inset:0; 100dvh）铺满整屏；
   只有键盘弹出（可视区比全高矮 120px 以上）才按 visualViewport 缩高、跟随 offsetTop。
   以前一直写像素，收键盘的事件被推迟 / 漏掉时就卡在键盘高度，下面露出面板页面。 */
var termVVMax = 0;
var TERM_KBD_MIN = 120;
function termFitView(){
  const v = $('#termView');
  if(!v || v.hidden || !v.style) return null;
  const vv = typeof window !== 'undefined' ? window.visualViewport : null;
  const ih = Math.round((typeof window !== 'undefined' && window.innerHeight) || 0);
  const h = Math.max(1, Math.round(vv ? vv.height : ih));
  const top = Math.max(0, Math.round(vv ? (vv.offsetTop || 0) : 0));
  if(!termVVMax || h > termVVMax) termVVMax = h;
  const full = Math.max(termVVMax, ih);
  const kbd = !!vv && full - h >= TERM_KBD_MIN;
  if(kbd){
    v.style.height = h + 'px';
    v.style.top = top + 'px';
    v.style.bottom = 'auto';
  }else{
    v.style.height = '';
    v.style.top = '';
    v.style.bottom = '';
  }
  v.classList.toggle('kbd', kbd);
  return {h, top, kbd};
}

// 收键盘时安卓常先发 resize、过一会儿 visualViewport 才稳定：补量两次
function termViewportLater(){
  [80, 400].forEach(ms => setTimeout(() => { if(termSess) termOnViewport(); }, ms));
}

// 行列真的变了才 fit；手指正在滑 / 惯性中先不动，结束后补一次
function termRefit(s){
  if(!s) return;
  clearTimeout(s.fitT);
  s.fitT = setTimeout(() => {
    s.fitT = 0;
    if(termSess !== s) return;
    if(termTouchBusy(s)){ s.vvDirty = true; return; }
    try{
      const p = s.fit.proposeDimensions ? s.fit.proposeDimensions() : null;
      if(p && p.cols === s.term.cols && p.rows === s.term.rows) return;
      s.fit.fit();
    }catch(e){}
  }, 120);
}

function termOnViewport(){
  const s = termSess;
  if(s && termTouchBusy(s)){ s.vvDirty = true; return; }
  termFitView();
  termRefit(s);
}

function termOnWinResize(){
  termOnViewport();
  termViewportLater();
}

function termOnRotate(){
  termVVMax = 0;
  termOnViewport();
}

function termWatchViewport(on){
  if(typeof window === 'undefined' || !window.addEventListener) return;
  const f = on ? 'addEventListener' : 'removeEventListener';
  // 先摘再挂：反复调不会叠出一堆监听
  if(on && window.removeEventListener){
    window.removeEventListener('resize', termOnWinResize);
    window.removeEventListener('orientationchange', termOnRotate);
    const v0 = window.visualViewport;
    if(v0 && v0.removeEventListener){
      v0.removeEventListener('resize', termOnViewport);
      v0.removeEventListener('scroll', termOnViewport);
    }
  }
  window[f]('resize', termOnWinResize);
  window[f]('orientationchange', termOnRotate);
  const vv = window.visualViewport;
  if(vv && vv[f]){
    vv[f]('resize', termOnViewport);
    vv[f]('scroll', termOnViewport);
  }
}

// 终端只从 VPS 页各台卡片上的「终端」、SSH 列表的「连接」进入（顶部不再有终端按钮）。
function initTerm(){
  const c = $('#tvClose');
  if(c) c.onclick = () => termCloseTab(termSess);   // 只关当前这个，其他照旧连着
  const m = $('#tvMin');
  if(m) m.onclick = termCollapse;                   // 收起：会话都留着，回面板
  const fl = $('#termFloat');
  if(fl) fl.onclick = termReopen;
  termCmdsInit();
  const keys = $('#termKeys');
  if(keys) keys.innerHTML = termBarHTML();
  [['#tcAll', termCopyAll], ['#tcSel', termCopyPicked], ['#tcClose', termCloseCopy],
    ['#tpSend', termPasteSend], ['#tpClose', termPasteCancel]].forEach(x => { const b = $(x[0]); if(b) b.onclick = x[1]; });
  if(!document.__termWake){
    document.__termWake = true;
    document.addEventListener('visibilitychange', termOnVisible);
    if(typeof window !== 'undefined' && window.addEventListener){
      window.addEventListener('online', termOnVisible);
      window.addEventListener('pageshow', termOnVisible);
    }
  }
  if(typeof document !== 'undefined' && document.addEventListener){
    document.addEventListener('click', ev => {
      const t = ev.target && ev.target.closest ? ev.target : null;
      if(!t) return;
      let b;
      if((b = t.closest('[data-termtabx]'))){
        const id = +b.dataset.termtabx;
        termCloseTab(termTabs.find(s => s.id === id));
      }else if((b = t.closest('[data-termtab]'))){
        const id = +b.dataset.termtab;
        termActivate(termTabs.find(s => s.id === id));
      }else if(t.closest('[data-termadd]')){
        // 再连一台：VPS 与 SSH 两组里选
        openTermPick();
      }else if((b = t.closest('[data-tpnew]')) && !b.disabled){
        termPickGo(b.dataset.tpk, b.dataset.tpid, true);
      }else if((b = t.closest('[data-tpgo]'))){
        termPickGo(b.dataset.tpk, b.dataset.tpid, false);
      }
    });
  }
  setTimeout(termResumeSaved, 0);
}

// 快捷键：同 CloudSSH，不拦 pointerdown / mousedown（按钮拿焦点、输入法这一轮收尾），click 里处理后再聚焦终端
if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const k = t.closest('[data-tk]');
  if(k) termPress(k.dataset.tk);
});

/* ---- 手机上滑动终端翻页（v1.7.8）----
   xterm 自带的触摸滚动把每次 touchmove 的几像素加到 viewport.scrollTop，再按行四舍五入，
   光标闪烁 / 输出一刷新又被拉回整行，慢慢滑几乎不动，也没有惯性；没被它处理的 touchmove
   还会让浏览器去拖整页（软键盘弹出时触发 visualViewport scroll → 重排、重 fit）。
   这里自己接管：手指 1:1 跟随（按真实行高换算、小数留着累加），松手按速度惯性衰减。 */
var TERM_TAP_SLOP = 10;      // px：超过才算滑动，否则是点按（点按照旧聚焦 / 弹键盘）
var TERM_VEL_WINDOW = 100;   // ms：松手速度取最后这段
var TERM_FLING_MIN = 0.3;    // px/ms：低于这个不惯性
var TERM_FLING_MAX = 8;      // px/ms
var TERM_FLING_STOP = 0.02;  // px/ms：惯性降到这个就停
var TERM_FLING_DECAY = 0.95; // 每 16ms 速度剩下的比例

function termCellHeight(term){
  try{
    const h = term._core._renderService.dimensions.css.cell.height;
    if(h > 0) return h;
  }catch(e){}
  try{
    const r = term.element && term.element.querySelector && term.element.querySelector('.xterm-rows');
    if(r && r.offsetHeight > 0 && term.rows > 0) return r.offsetHeight / term.rows;
  }catch(e){}
  const fs = (term && term.options && term.options.fontSize) || 14;
  return Math.max(1, fs * 1.2);
}

// 像素 → 整行，余下的小数留给下一次。px > 0 = 手指往上推 = 看更新的内容
function termTouchLines(acc, px, cellH){
  const a = (acc || 0) + px;
  const h = cellH > 0 ? cellH : 1;
  const n = Math.trunc(a / h);
  return {lines: n, acc: a - n * h};
}

// 松手速度（px/ms，正 = 往上推）：只看最后 TERM_VEL_WINDOW 内的样本；停住再松手就是 0
function termTouchVelocity(samples, now){
  if(!samples || samples.length < 2) return 0;
  const last = samples[samples.length - 1];
  if(now - last.t > TERM_VEL_WINDOW) return 0;
  let first = last;
  for(let i = samples.length - 1; i >= 0; i--){
    if(last.t - samples[i].t > TERM_VEL_WINDOW) break;
    first = samples[i];
  }
  const dt = last.t - first.t;
  if(dt <= 0) return 0;
  const v = (first.y - last.y) / dt;
  return Math.max(-TERM_FLING_MAX, Math.min(TERM_FLING_MAX, v));
}

function termFlingDecay(v, dt){ return v * Math.pow(TERM_FLING_DECAY, dt / 16); }

// 鼠标模式（htop / 开了 mouse 的 vim、tmux）→ 发滚轮；备用屏没鼠标 → 不管；其余滚回滚缓冲
function termScrollMode(term){
  try{ if(term.modes && term.modes.mouseTrackingMode && term.modes.mouseTrackingMode !== 'none') return 'mouse'; }catch(e){}
  try{ if(term.buffer.active.type === 'alternate') return 'none'; }catch(e){}
  return 'buffer';
}

// 滚 n 行；返回是否真的动了（到顶 / 到底就停惯性）
function termScrollBy(s, n, pt){
  if(!n) return true;
  const term = s.term;
  const mode = termScrollMode(term);
  if(mode === 'buffer'){
    let before = null;
    try{ before = term.buffer.active.viewportY; }catch(e){}
    try{ term.scrollLines(n); }catch(e){ return false; }
    let after = null;
    try{ after = term.buffer.active.viewportY; }catch(e){}
    return before === null || after === null || before !== after;
  }
  if(mode === 'mouse'){
    const tgt = (term.element && term.element.querySelector && term.element.querySelector('.xterm-screen')) || term.element;
    if(!tgt || !tgt.dispatchEvent || typeof WheelEvent === 'undefined') return false;
    const p = pt || s.touchPt || {x: 0, y: 0};
    s.wheeling = true; // 同 CloudSSH dispatchingMobileWheel：滚轮上报不吃锁定
    try{
      for(let i = 0; i < Math.abs(n); i++){
        tgt.dispatchEvent(new WheelEvent('wheel', {deltaY: n > 0 ? 1 : -1, deltaMode: 1,
          clientX: p.x, clientY: p.y, bubbles: true, cancelable: true}));
      }
    }catch(e){ return false; }
    finally{ s.wheeling = false; }
    return true;
  }
  return false;
}

// 手指按着 / 惯性中算忙；但一个手势 3 秒没任何触摸事件（touchend 丢了）就当已结束，别永远卡住重排
var TERM_TOUCH_STALE = 3000;
function termTouchBusy(s){
  if(!s) return false;
  if(s.touch && termNow() - (s.touch.last || 0) > TERM_TOUCH_STALE) termTouchDrop(s);
  return !!(s.touch || s.fling);
}

function termTouchDrop(s){
  termTouchUntarget(s);
  s.touch = null;
}

function termTouchFind(list, id){
  if(!list) return null;
  for(let i = 0; i < list.length; i++) if(list[i].identifier === id) return list[i];
  return null;
}

function termNow(){ return (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now(); }

function termFlingStop(s){
  if(!s || !s.fling) return;
  try{ if(s.flingRaf) cancelAnimationFrame(s.flingRaf); }catch(e){}
  s.fling = null;
  s.flingRaf = 0;
  termTouchIdle(s);
}

// 手势全部结束：补做期间被推迟的 visualViewport 调整
function termTouchIdle(s){
  if(termTouchBusy(s) || !s.vvDirty) return;
  s.vvDirty = false;
  if(termSess === s) termOnViewport();
}

function termTouchStart(s, e){
  const hadFling = !!s.fling;
  termFlingStop(s);
  if(!e.touches || e.touches.length !== 1){ termTouchDrop(s); return; }
  const t = e.touches[0];
  const now = termNow();
  termTouchUntarget(s);
  s.touch = {id: t.identifier, y0: t.clientY, x0: t.clientX, y: t.clientY, acc: 0, moved: false,
    stopped: hadFling, samples: [{y: t.clientY, t: now}], cell: termCellHeight(s.term), last: now};
  s.touchPt = {x: t.clientX, y: t.clientY};
  if(e.stopPropagation) e.stopPropagation(); // 不让 xterm 自己的触摸滚动再滚一遍
  termTouchTarget(s, e.target);
}

/* v1.7.9 关键修复：手指按在有字的地方，触摸目标是 .xterm-rows 里的 <span>。xterm 的 DOM 渲染器
   每滚一行 / 光标一闪就 row.replaceChildren() 换掉这些 span，按住的那个 span 脱离文档后，
   后续 touchmove / touchend 只派发给这个游离节点，再也到不了 #termBox（捕获阶段也到不了），
   于是只滚第一下；touchend 丢了 s.touch 还一直挂着，visualViewport 调整被永远推迟（键盘收起后
   终端停在键盘高度）。所以 touchstart 时把 move / end 也直接挂到触摸目标本身上。 */
function termTouchTarget(s, el){
  if(!el || !el.addEventListener || el === s.touchBox) return;
  s.touchEl = el;
  el.addEventListener('touchmove', s.onTM, {passive: false});
  el.addEventListener('touchend', s.onTE, {passive: false});
  el.addEventListener('touchcancel', s.onTE, {passive: false});
}

function termTouchUntarget(s){
  const el = s.touchEl;
  s.touchEl = null;
  if(!el || !el.removeEventListener) return;
  el.removeEventListener('touchmove', s.onTM);
  el.removeEventListener('touchend', s.onTE);
  el.removeEventListener('touchcancel', s.onTE);
}

// 同一个事件经 #termBox 捕获和目标本身各来一次时只算一次
function termTouchSeen(s, e){
  if(!e || typeof e !== 'object') return false;
  if(s.lastTouchEv === e) return true;
  s.lastTouchEv = e;
  return false;
}

function termTouchMove(s, e){
  const g = s.touch;
  if(!g) return;
  if(termTouchSeen(s, e)) return;
  g.last = termNow();
  const t = termTouchFind(e.touches, g.id) || termTouchFind(e.changedTouches, g.id);
  if(e.stopPropagation) e.stopPropagation();
  if(e.cancelable && e.preventDefault) e.preventDefault(); // 页面不跟着动
  if(!t) return;
  if(!g.moved && Math.abs(t.clientY - g.y0) < TERM_TAP_SLOP && Math.abs(t.clientX - g.x0) < TERM_TAP_SLOP) return;
  g.moved = true;
  const now = termNow();
  const r = termTouchLines(g.acc, g.y - t.clientY, g.cell);
  g.acc = r.acc;
  g.y = t.clientY;
  g.samples.push({y: t.clientY, t: now});
  if(g.samples.length > 20) g.samples.shift();
  s.touchPt = {x: t.clientX, y: t.clientY};
  if(r.lines) termScrollBy(s, r.lines);
}

function termTouchEnd(s, e){
  const g = s.touch;
  if(!g) return;
  if(termTouchSeen(s, e)) return;
  if(e.stopPropagation) e.stopPropagation();
  if(e.touches && termTouchFind(e.touches, g.id)){ g.last = termNow(); return; } // 还有这根手指
  termTouchUntarget(s);
  s.touch = null;
  // 滑过 / 只是按停惯性：别再合成点击（不弹键盘）
  if((g.moved || g.stopped) && e.cancelable && e.preventDefault) e.preventDefault();
  const v = g.moved && e.type !== 'touchcancel' ? termTouchVelocity(g.samples, termNow()) : 0;
  if(Math.abs(v) >= TERM_FLING_MIN) termFlingStart(s, v, g.acc, g.cell);
  else termTouchIdle(s);
}

function termFlingStart(s, v, acc, cell){
  if(typeof requestAnimationFrame === 'undefined') return termTouchIdle(s);
  let last = termNow();
  const st = {v, acc: acc || 0};
  s.fling = st;
  const step = () => {
    s.flingRaf = 0;
    if(termSess !== s || s.fling !== st) return;
    const now = termNow();
    const dt = Math.min(64, Math.max(1, now - last));
    last = now;
    const r = termTouchLines(st.acc, st.v * dt, cell);
    st.acc = r.acc;
    st.v = termFlingDecay(st.v, dt);
    const moved = r.lines ? termScrollBy(s, r.lines) : true;
    if(!moved || Math.abs(st.v) < TERM_FLING_STOP){ s.fling = null; return termTouchIdle(s); }
    s.flingRaf = requestAnimationFrame(step);
  };
  s.flingRaf = requestAnimationFrame(step);
}

// 只在触摸设备上接管（鼠标 / 触控板滚轮照旧走 xterm）
function termTouchBind(s, box, on){
  if(!box || !box.addEventListener) return;
  if(on){
    s.touchBox = box;
    s.onTS = e => termTouchStart(s, e);
    s.onTM = e => termTouchMove(s, e);
    s.onTE = e => termTouchEnd(s, e);
    box.addEventListener('touchstart', s.onTS, {capture: true, passive: true});
    box.addEventListener('touchmove', s.onTM, {capture: true, passive: false});
    box.addEventListener('touchend', s.onTE, {capture: true, passive: false});
    box.addEventListener('touchcancel', s.onTE, {capture: true, passive: false});
  }else if(s.onTS && box.removeEventListener){
    box.removeEventListener('touchstart', s.onTS, {capture: true});
    box.removeEventListener('touchmove', s.onTM, {capture: true});
    box.removeEventListener('touchend', s.onTE, {capture: true});
    box.removeEventListener('touchcancel', s.onTE, {capture: true});
    termTouchUntarget(s);
    s.touch = null;
    s.touchBox = null;
  }
}
