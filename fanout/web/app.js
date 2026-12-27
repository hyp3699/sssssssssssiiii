const $ = s => document.querySelector(s);
const ICON = {
  copy:'<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  stop:'<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>',
  redo:'<svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
  ok:'<svg viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>',
  bad:'<svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
  run:'<svg viewBox="0 0 24 24" class="spin"><path d="M21 12a9 9 0 1 1-6.2-8.5"/></svg>',
  wait:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/></svg>',
  plus:'<svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>',
  trash:'<svg viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
  x:'<svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
  lock:'<svg viewBox="0 0 24 24" class="lock"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  qr:'<svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3z"/><path d="M20 14v7h-6"/></svg>',
  dl:'<svg viewBox="0 0 24 24"><path d="M12 3v12"/><path d="m7 11 5 5 5-5"/><path d="M4 21h16"/></svg>'
};

// 界面挂在随机前缀下，请求一律走相对路径
// 多 VPS：当前操作的 VPS（local = 本机），记在 localStorage。
// 请求带 X-Fanout-Server 头，主面板验完登录后转给那台子机。
var srvCur = 'local';
try{ srvCur = localStorage.getItem('fanout-server') || 'local'; }catch(e){}

// 切 VPS 就 +1。切走那一刻已经在路上的请求（出口 / 规则 / 用户 / 入站…）
// 回来时序号已经对不上，一律按过期的丢掉：否则慢一点的那一包会把上一台
// VPS 的出口、规则、用户盖到新 VPS 的界面上，看着像「切了没生效」。
var srvGen = 0;
function srvStale(gen){ return gen !== srvGen; }
function srvOpts(opts, id){
  const sid = id || srvCur;
  const o = Object.assign({}, opts || {});
  if(sid && sid !== 'local') o.headers = Object.assign({}, o.headers || {}, {'X-Fanout-Server': sid});
  return o;
}

async function api(path, opts){
  const r = await fetch(path.replace(/^\//, ''), srvOpts(opts));
  if(r.status === 401){ location.reload(); throw new Error('登录已过期'); }
  const d = await r.json().catch(()=>({}));
  // v1.7.21：12 小时安全验证过期了：只清本地缓存，不在后台轮询里弹窗（点按钮时自然再弹）
  if(r.status === 403 && d && d.need_unlock && typeof unlockReset === 'function') unlockReset();
  if(!r.ok){ const e = new Error(d.error || ('HTTP '+r.status)); e.data = d; e.status = r.status; throw e; }
  return d;
}
function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

let toastTimer;
function toast(msg, bad){
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast show' + (bad ? ' bad' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, 2400);
}
// 异步操作期间禁用按钮并改文案：慢请求（reload、CF API、隧道启动）
// 没 pending 状态时点了像没点，还能重复点重复提交。finally 必恢复，
// 抛错也不会把按钮永久灰掉。只用于纯文字按钮（会覆盖内部图标）。
async function withBusy(btn, fn){
  if(!btn) return fn();
  const t = btn.textContent;
  btn.disabled = true;
  btn.textContent = '处理中…';
  try{ return await fn(); }
  finally{ if(btn.isConnected){ btn.disabled = false; btn.textContent = t; } }
}
// 兜底：没人 catch 的异步错误也要有反馈，不能点了按钮像没点。
// 已被调用方 catch 的不会触发这里；3 秒节流防后台轮询刷屏。
let lastUnhandledToast = 0;
if(window.addEventListener) window.addEventListener('unhandledrejection', e => {
  const now = Date.now();
  if(now - lastUnhandledToast < 3000) return;
  lastUnhandledToast = now;
  toast('操作失败：' + String((e.reason && e.reason.message) || e.reason || '未知错误'), true);
});
async function copy(text, label){
  // navigator.clipboard 只在 HTTPS/localhost 下存在，而面板通常是 http://IP 访问，
  // 所以必须留一条 execCommand 兜底路径，否则复制在正常使用场景里必然失败。
  // 剪贴板里只能是传入的 text 本身，不混页面文字。
  if(navigator.clipboard && window.isSecureContext){
    try{ await navigator.clipboard.writeText(text); toast(label || '已复制'); return; }
    catch(e){}
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  // 放在视口内但不可见：置于视口外会让 iOS 在聚焦时滚动页面
  ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;padding:0;border:0';
  document.body.appendChild(ta);
  const prev = document.activeElement;
  ta.focus();
  ta.setSelectionRange(0, ta.value.length);
  let ok = false;
  try{ ok = document.execCommand('copy'); }catch(e){}
  ta.remove();
  if(prev && prev.focus) prev.focus();
  toast(ok ? (label || '已复制') : '复制失败，请手动选中', !ok);
}

let view = {exits:[], inbounds:[], rules:[], panel:'', backend:'', public_ip:''};
// 切过 VPS、新 VPS 的出口/规则还没读回来：列表位置只显示「读取中」，
// 不能把上一台的出口当新 VPS 的展示，也不能弹「还没有出口」误导人。
var viewStale = false;

// 后端是 fanout 管理的 sing-box。fanout 自己只管出口（socks 出站）和分流规则。
function backendName(){ return 'sing-box'; }

const STATUS = {up:'已连通', starting:'连接中', failed:'失败', stopped:'已停止'};

function renderExits(){
  const list = $('#list');
  if(viewStale){
    $('#ecount').textContent = '';
    $('#stopall').disabled = true;
    list.innerHTML = '<div class="empty">读取中…</div>';
    return;
  }
  const n = view.exits.length;
  $('#ecount').textContent = n ? n + ' 个' : '';
  $('#stopall').disabled = !n;

  if(!n){
    list.innerHTML = '<div class="empty">还没有出口'
      + '<div><button class="primary" id="newexit2">'
      + '<svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>'
      + '新建出口</button></div></div>';
    return;
  }

  list.innerHTML = view.exits.map(e => {
    const label = e.exit_ip || (e.status === 'starting' ? '连接中…' : '—');
    // 出口这一行列出指向它的分流规则，点开即编辑
    const chips = (e.rules || []).length
      ? e.rules.map(r => '<button class="chip" data-rule="' + r.id + '" title="分流规则'
          + (r.enabled ? '' : '（已停用）') + '"' + (r.enabled ? '' : ' style="opacity:.5"') + '>'
          + esc(r.name || ('规则 #' + r.id)) + '</button>').join('')
      : '<button class="chip none" data-newrule="' + esc(e.host) + '" title="新建分流规则">无规则</button>';
    const err = e.status === 'failed' && e.err
      ? '<div class="errline" title="' + esc(e.err) + '">' + esc(e.err) + '</div>' : '';
    // country 后端已经给成"国旗 中文"，再拼国家码就重复了
    const place = esc(e.country || e.region || '—');
    return '<div class="exit">'
      + '<div class="row">'
      +   '<span class="dot ' + e.status + '" title="' + (STATUS[e.status] || e.status) + '"></span>'
      +   '<span class="ip">' + esc(label) + '</span>'
      +   '<span class="meta">' + place + ' · ' + esc(e.host) + '</span>'
      +   '<span class="chips">' + chips + '</span>'
      +   '<span class="socks"><button data-cred="' + e.slot + '" title="SOCKS5 访问凭据">'
      +     ICON.lock + ':' + e.port + '</button></span>'
      +   '<span class="acts">'
      +     '<button class="icon" data-ovpn="' + e.slot + '" title="导出到手机（手机直连出口）">' + ICON.dl + '</button>'
      +     '<button class="icon" data-swap="' + e.slot + '" title="换一个节点">' + ICON.redo + '</button>'
      +     '<button class="icon" data-stop="' + e.slot + '" title="停止这个出口">' + ICON.stop + '</button>'
      +   '</span>'
      + '</div>' + err + '</div>';
  }).join('');
}

// ---- 分流规则列表 ----
const RSTATE = {up:'出口已连通', down:'出口还没连通，规则暂不生效', gone:'出口已停掉，规则不生效（编辑换一个出口）'};
const OSTATE = {up:'已有出站，始终生效', gone:'配置目录里已经没有这个出站，规则不生效（编辑换一个目标）'};
function stateTip(r){ return (r.target === 'outbound' ? OSTATE : RSTATE)[r.exit_state] || ''; }

function shortRS(src){
  if(/^geo(site|ip):/i.test(src)) return src;
  try{ const u = new URL(src); return u.pathname.split('/').pop() || u.host; }catch(e){ return src; }
}
function ruleCond(r){
  if(r.all) return '全部流量';
  const parts = [];
  const d = r.domains || [];
  if(d.length) parts.push(d.slice(0, 3).join(' ') + (d.length > 3 ? ' 等 ' + d.length + ' 条' : ''));
  const s = (r.local_rule_sets || []).concat((r.rule_sets || []).map(x => shortRS(x.source)));
  if(s.length) parts.push('规则集 ' + s.join(' '));
  return parts.join(' ｜ ');
}

function renderRules(){
  const box = $('#rules');
  if(viewStale){
    $('#rcount').textContent = '';
    box.innerHTML = '<div class="empty small">读取中…</div>';
    return;
  }
  const list = view.rules || [];
  $('#rcount').textContent = list.length ? list.length + ' 条' : '';
  if(!list.length){
    box.innerHTML = '<div class="empty small">还没有分流规则。新建一条：选用户，填域名或规则集，选出口——只有命中的流量走出口。</div>';
    return;
  }
  box.innerHTML = list.map((r, i) => {
    const dot = !r.enabled ? 'off' : (r.active ? 'up' : 'failed');
    const tip = !r.enabled ? '已停用' : (r.active ? '生效中' : (stateTip(r) || '不生效'));
    const miss = new Set(r.missing_users || []);
    const missTag = new Set(r.missing_inbound_tags || []);
    const tagProto = new Map((view.inbounds || []).map(i => [i.tag, i.protocol]));
    const ins = (r.users || []).map(t => '<span class="chip static' + (miss.has(t) ? ' miss' : '') + '"'
      + (miss.has(t) ? ' title="配置目录里的入站已经没有这个用户"' : '') + '>' + esc(t) + '</span>').join('')
      + (r.inbound_tags || []).map(t => '<span class="chip static' + (missTag.has(t) ? ' miss' : '') + '"'
        + (missTag.has(t) ? ' title="这个节点已经删了"' : (tagProto.get(t) === 'wireguard' ? ' title="WireGuard 整节点"' : ' title="整节点分流"')) + '>' + esc(t) + '</span>').join('');
    const name = r.name || ('规则 #' + r.id);
    return '<div class="rule' + (r.enabled ? '' : ' off') + '">'
      + '<span class="dot ' + dot + '" title="' + esc(tip) + '"></span>'
      + '<span class="rno">' + (i + 1) + '</span>'
      + '<span class="rname">' + esc(name) + '</span>'
      + '<span class="chips">' + ins + '</span>'
      + '<span class="rcond" title="' + esc(ruleCond(r)) + '">' + esc(ruleCond(r)) + '</span>'
      + '<span class="rexit' + (r.exit_state === 'up' ? '' : ' bad') + '" title="' + esc(stateTip(r)) + '">→ '
      +   esc(r.exit_label || r.outbound || r.exit)
      +   (r.exit_state === 'gone' ? (r.target === 'outbound' ? '（已不存在）' : '（已停）') : '') + '</span>'
      + '<span class="acts">'
      +   '<button class="icon" data-rmove="' + r.id + '" data-dir="up" title="上移"' + (i === 0 ? ' disabled' : '') + '>'
      +     '<svg viewBox="0 0 24 24"><path d="m18 15-6-6-6 6"/></svg></button>'
      +   '<button class="icon" data-rmove="' + r.id + '" data-dir="down" title="下移"' + (i === list.length - 1 ? ' disabled' : '') + '>'
      +     '<svg viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg></button>'
      +   '<button class="icon" data-renable="' + r.id + '" data-on="' + (r.enabled ? '0' : '1') + '" title="' + (r.enabled ? '停用' : '启用') + '">'
      +     (r.enabled ? ICON.stop : ICON.ok) + '</button>'
      +   '<button class="icon" data-rule="' + r.id + '" title="编辑">'
      +     '<svg viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg></button>'
      +   '<button class="icon danger" data-rdel="' + r.id + '" data-name="' + esc(name) + '" title="删除">' + ICON.trash + '</button>'
      + '</span></div>';
  }).join('');
}

// ---- 用户：限速 / 流量限制 ----
let users = {users:[], traffic_ready:false, speed_ready:false}, curUser = '';
const MODE = {bidirectional:'上传+下载', upload:'仅上传', download:'仅下载'};
const PERIOD = {none:'不重置', day:'每天重置', month:'每月重置'};

function fmtBytes(n){
  n = Number(n) || 0;
  const u = ['B','KB','MB','GB','TB']; let i = 0;
  while(n >= 1024 && i < u.length - 1){ n /= 1024; i++; }
  return (i ? n.toFixed(2).replace(/\.?0+$/, '') : n) + ' ' + u[i];
}
function trimN(v){ return String(Math.round(v * 100) / 100); }
// 与后端 speedToBps / speedText 一致：MB = 1000*1000 字节/秒，Mbps = MB/8
function speedBps(input){
  const s = String(input || '').replace(/\s+/g, '');
  if(/^\d*\.?\d+$/.test(s)) return parseFloat(s) * 1e6;
  const m = s.match(/^(\d+)([A-Za-z]+)(\/[sS])?$/);
  if(!m) return 0;
  const n = Number(m[1]), u = m[2];
  const l = u.toLowerCase();
  if(l === 'kbps') return n * 1000 / 8;
  if(l === 'mbps') return n * 1e6 / 8;
  if(l === 'gbps') return n * 1e9 / 8;
  if(l === 'k' || l === 'kb') return n * 1000;
  if(l === 'm' || l === 'mb') return n * 1e6;
  if(l === 'g' || l === 'gb') return n * 1e9;
  return 0;
}
function speedLabel(bps){
  const a = bps >= 1e6 ? trimN(bps / 1e6) + ' MB/s' : bps >= 1000 ? trimN(bps / 1000) + ' KB/s' : Math.round(bps) + ' B/s';
  const m = bps * 8 / 1e6;
  return a + '（实际网速 ' + (m >= 1 ? trimN(m) + ' Mbps' : trimN(bps * 8 / 1000) + ' Kbps') + '）';
}
function trafText(u){
  const t = u.traffic;
  if(!t) return '未设置';
  if(u.missing && !t.enabled) return '已停用';
  return fmtBytes(u.period_total) + ' / ' + fmtBytes(t.limit_bytes) + ' · ' + (PERIOD[t.period] || '不重置')
    + (u.missing ? ' · 已停用' : '');
}

function renderUsers(){
  if(typeof renderNodes === 'function') try{ renderNodes(); }catch(e){}
  const box = $('#users');
  const list = users.users || [];
  $('#ucount').textContent = list.length ? list.length + ' 个' : '';
  if(!list.length){
    box.innerHTML = '<div class="empty small">配置目录里的入站还没有用户。</div>';
    return;
  }
  const uipWarn = (users.user_ip_limit_warn && list.some(u => u.ip_limit))
    ? '<div class="hintline">' + esc(users.user_ip_limit_warn) + '</div>' : '';
  box.innerHTML = uipWarn + list.map(u => {
    const ins = u.missing
      ? '<span class="chip static miss" title="不在任何入站里（可能已到量停用）">不在入站</span>'
      : (u.inbounds || []).map(t => '<span class="chip static">' + esc(t) + '</span>').join('');
    const noLim = u.wg_only ? 'WireGuard 不支持' : (u.single_user ? 'Snell / SS 单用户不支持' : '');
    const sp = noLim || (u.speed ? (u.speed.text + ' ' + (MODE[u.speed.mode] || '')) : '未设置');
    const tbad = u.missing;
    return '<div class="rule">'
      + '<span class="rname">' + esc(u.name) + '</span>'
      + '<span class="chips">' + ins + '</span>'
      + '<span class="rcond">已用 ' + esc(fmtBytes(u.total)) + (u.rules ? ' ｜ 分流 ' + u.rules + ' 条' : '') + '</span>'
      + '<span class="uinfo' + (tbad ? ' bad' : '') + '">流量 ' + esc(noLim || trafText(u)) + '</span>'
      + '<span class="uinfo">限速 ' + esc(sp) + '</span>'
      + (u.expired ? '<span class="uinfo bad">已过期（' + esc(u.expire_at) + '）</span>'
        : (u.expire_at ? '<span class="uinfo">到期 ' + esc(u.expire_at) + '（剩余 ' + u.days_left + ' 天）</span>' : ''))
      + (u.ip_limit ? '<span class="uinfo">设备连接数量上限 ' + u.ip_limit + ((u.online_ips || []).length ? ' · 在线 ' + u.online_ips.length + ' 个 IP' : '') + '</span>' : '')
      + '<span class="acts"><button class="icon" data-ulimit="' + esc(u.name) + '" title="限速 / 流量限制">'
      +   '<svg viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg></button></span>'
      + '</div>';
  }).join('');
}

function calcSpeedHint(){
  const v = $('#uspeed').value.trim();
  const bps = speedBps(v);
  $('#uspeedcalc').textContent = v && bps > 0
    ? '填 ' + v + ' → ' + speedLabel(bps)
    : '1 MB/s = 8 Mbps：填 1，实际网速就是 8 Mbps';
}
$('#uspeed').oninput = calcSpeedHint;

function fillUser(){
  const u = (users.users || []).find(x => x.name === curUser);
  if(!u) return;
  $('#utitle').textContent = '用户 ' + u.name;
  // WireGuard 没有 auth_user：只挂 WG 的用户限速/流量入口整体禁用并说明；
  // 混挂普通入站时限速只对普通入站那部分流量生效，WG 部分不限。
  const singleUser = !!u.single_user;
  const wgNote = u.wg_only
    ? '该用户只挂在 WireGuard 节点上：WireGuard 没有用户名身份（auth_user），限速、流量统计、到量停用、设备连接数量都不支持，下面限速/流量入口已禁用；到期时间对 WireGuard 生效（到期摘 peer）。'
    : (singleUser
      ? '这是 Snell / Shadowsocks 单用户方法节点的主用户：没有用户数组（auth_user），限速、流量统计、设备连接数量都不支持，下面限速/流量/设备连接数量入口已禁用；到期时间完整支持（到期替换共享密钥，续期或取消到期后自动恢复节点）。'
      : (u.has_wg ? '该用户也挂在 WireGuard 节点上：限速/流量/设备连接数量只对普通入站的流量生效，WireGuard 部分不限、也不计入统计；到期停用对 WireGuard 生效。' : ''));
  $('#uspeedcur').textContent = (wgNote ? wgNote + '　｜　' : '')
    + '当前限速：' + (u.speed ? u.speed.text + ' ' + (MODE[u.speed.mode] || '') : '未设置')
    + (u.rules ? '　｜　该用户有 ' + u.rules + ' 条分流规则，限速后照常生效' : '')
    + (users.speed_ready ? '' : '　｜　当前内核不支持限速，需要 -xhttp-limiter 版 sing-box');
  $('#utrafcur').textContent = (users.traffic_ready ? '' : '未检测到流量统计服务（需要先用 sing-box-08.sh 安装）　｜　')
    + '流量限制：' + trafText(u) + '　｜　本周期已用 ' + fmtBytes(u.period_total) + '，累计 ' + fmtBytes(u.total);
  const wgOnly = !!u.wg_only;
  const lockLimits = wgOnly || singleUser;
  // IP 上限对只挂 WG 的用户 / Snell 单用户等不生效（无 auth_user），输入框一并禁用；
  // 到期框保留（到期摘 peer / 替换共享密钥，对 WG 与单用户协议都生效）。
  ['#uspeed', '#umode', '#uspeedsave', '#ulimit', '#uperiod', '#utrafsave', '#uiplimit'].forEach(sel => {
    const el = $(sel); if(el) el.disabled = lockLimits;
  });
  $('#uspeeddel').disabled = lockLimits || !u.speed;
  $('#utrafdel').disabled = lockLimits || !u.traffic;
  $('#uexpcur').textContent = (u.expired
      ? '已过期（到期日 ' + u.expire_at + '），已停用；改到未来日期保存即恢复'
      : (u.expire_at ? '到期 ' + u.expire_at + '（剩余 ' + u.days_left + ' 天）' : '不限期'))
    + '　｜　' + (u.ip_limit
      ? '设备连接数量上限 ' + u.ip_limit + ((u.online_ips || []).length ? '，当前在线 ' + u.online_ips.join('、') : '')
      : '设备连接数量不限')
    + (users.speed_ready ? '' : '　｜　当前内核不支持设备连接数量，需要 -xhttp-limiter 版 sing-box')
    + ((u.ip_limit && users.user_ip_limit_warn) ? '　｜　' + users.user_ip_limit_warn : '');
  $('#uexpdel').disabled = !u.expire_at && !u.ip_limit;
}

// 限速/流量弹窗。after：保存后回调（节点面板据此刷新自己）
let userAfter = null;
async function openUser(name, after){
  curUser = name;
  userAfter = after || null;
  let u = (users.users || []).find(x => x.name === name);
  if(!u){
    // 列表可能还没拉到或刚加的用户，先刷新一次再找
    try{ users = await api('/api/users'); renderUsers(); }
    catch(e){ toast('读取用户失败：' + String((e && e.message) || e), true); return; }
    u = (users.users || []).find(x => x.name === name);
  }
  if(!u){ toast('入站里还没有这个用户，先把他挂到入站上', true); return; }
  $('#uspeed').value = u.speed ? (u.speed.speed.match(/^\d+MB$/) ? u.speed.speed.slice(0, -2) : u.speed.speed) : '';
  $('#umode').value = u.speed ? u.speed.mode : 'bidirectional';
  $('#ulimit').value = u.traffic && u.traffic.enabled
    ? (u.traffic.limit_unit === 'GB' ? String(u.traffic.limit_value) : u.traffic.limit_value + 'MB') : '';
  $('#uperiod').value = (u.traffic && u.traffic.period) || 'none';
  $('#uexpire').value = u.expire_at || '';
  $('#uiplimit').value = u.ip_limit ? String(u.ip_limit) : '';
  calcSpeedHint();
  fillUser();
  openModal('userbox');
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-ulimit]');
  if(b && !b.closest('#nodebody')) openUser(b.dataset.ulimit);
});

async function userPost(path, body, btn, ok){
  btn.disabled = true;
  try{
    await api(path, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    users = await api('/api/users'); renderUsers(); fillUser();
    if(typeof renderSubs === 'function') renderSubs();
    if(userAfter) userAfter();
    toast(ok);
  }catch(err){ toast(err.message, true); }
  btn.disabled = false;
}
$('#uspeedsave').onclick = e => {
  const v = $('#uspeed').value.trim();
  if(!v || !(speedBps(v) > 0)){ toast('请输入限速，例如 10、0.5、500KB、100Mbps', true); return; }
  userPost('/api/users/speed', {name: curUser, speed: v, mode: $('#umode').value}, e.target, '限速已保存');
};
$('#uspeeddel').onclick = async e => {
  if(!(await confirmBox('取消 ' + curUser + ' 的限速？'))) return;
  $('#uspeed').value = ''; calcSpeedHint();
  userPost('/api/users/speed', {name: curUser, speed: ''}, e.target, '已取消限速');
};
$('#utrafsave').onclick = e => {
  const v = $('#ulimit').value.trim();
  if(!v || v === '0'){ toast('请输入流量限制，例如 2（=2GB）、500MB', true); return; }
  userPost('/api/users/traffic', {name: curUser, limit: v, period: $('#uperiod').value}, e.target, '流量限制已保存，本周期流量已清零');
};
$('#utrafdel').onclick = async e => {
  if(!(await confirmBox('取消 ' + curUser + ' 的流量限制？'))) return;
  $('#ulimit').value = '';
  userPost('/api/users/traffic', {name: curUser, limit: '0'}, e.target, '已取消流量限制');
};
$('#uexpsave').onclick = e => {
  // WG-only 时 IP 输入框禁用，按 0 保存（后端也会拦截 ip_limit>0）。
  const ip = $('#uiplimit').disabled ? '' : $('#uiplimit').value.trim();
  const n = ip === '' ? 0 : Number(ip);
  if(!Number.isInteger(n) || n < 0 || n > 100){ toast('设备连接数量填 0–100 的整数（0 不限）', true); return; }
  userPost('/api/users/limit', {name: curUser, expire_at: $('#uexpire').value, ip_limit: n}, e.target, '到期/设备连接数量已保存');
};
$('#uexpdel').onclick = async e => {
  if(!(await confirmBox('清除 ' + curUser + ' 的到期时间与设备连接数量？'))) return;
  $('#uexpire').value = ''; $('#uiplimit').value = '';
  userPost('/api/users/limit', {name: curUser, expire_at: '', ip_limit: 0}, e.target, '已清除到期/设备连接数量');
};

// ---- 入站（只读） ----
async function poll(){
  const gen = srvGen;
  try{
    const v = await api('/api/exits');
    if(srvStale(gen)) return;
    view = v;
    viewStale = false;
    $('#panel').textContent = view.panel
      ? (backendName() + ': ' + view.panel)
      : '';
    renderExits();
    renderRules();
    if(typeof onPollTick==='function') onPollTick();
  }catch(e){
    // 切过去之后一次都没读到（离线 / 面板未运行）：别一直停「读取中」
    if(!srvStale(gen) && viewStale){
      const m = String((e && e.message) || e || '读取失败');
      if($('#list')) $('#list').innerHTML = '<div class="empty">读取失败：' + esc(m) + '</div>';
      if($('#rules')) $('#rules').innerHTML = '<div class="empty small">读取失败：' + esc(m) + '</div>';
    }
  }
  if(srvStale(gen)) return;
  try{ const u = await api('/api/users'); if(!srvStale(gen)){ users = u; renderUsers(); } }catch(e){}
}

// ---- 新建向导 ----
let regions = [], region = '', regionsLoaded = false;

// 打开时挪到 body 最后：后开的弹窗永远叠在前一个上面（比如节点面板里点限速/流量）
// v1.7.23：终端开着时被藏起来（underterm）的弹窗再次打开要显出来，不然点了没反应
function openModal(id){ const m = $('#' + id); document.body.appendChild(m); m.classList.remove('underterm'); m.classList.add('open'); if(typeof dselSyncAll === 'function') dselSyncAll(m); }
function closeModal(id){ $('#' + id).classList.remove('open'); }

document.addEventListener('click', e => {
  const c = e.target.closest('[data-close]');
  if(c) closeModal(c.dataset.close);
});
document.addEventListener('keydown', e => {
  if(e.key !== 'Escape') return;
  // 深色下拉菜单开着时 Esc 只收起菜单，不动底下的弹窗。
  if(typeof dselMenu !== 'undefined' && dselMenu && typeof dselClose === 'function'){ dselClose(); return; }
  // 确认弹窗开着时 Esc = 取消确认，不动底下的弹窗（cfDone 在 admin.js 里）。
  const cb = document.getElementById('confirmbox');
  if(cb && cb.classList.contains('open') && typeof cfDone === 'function'){ cfDone(false); return; }
  // 输入弹窗开着时 Esc = 取消输入（pfDone 在 admin.js 里）。
  const pb = document.getElementById('promptbox');
  if(pb && pb.classList.contains('open') && typeof pfDone === 'function'){ pfDone(null); return; }
  document.querySelectorAll('.modal.open').forEach(m => m.classList.remove('open'));
});
document.querySelectorAll('.modal').forEach(m => {
  m.onclick = e => { if(e.target === m) m.classList.remove('open'); };
});

function renderRegions(){
  const kw = $('#rgfilter').value.trim().toLowerCase();
  const list = regions.filter(r => !kw
    || r.code.toLowerCase().includes(kw) || r.name.toLowerCase().includes(kw));
  $('#regions').innerHTML = ['<button class="rg' + (region === '' ? ' sel' : '')
      + '" data-rg=""><b>不限地区</b><em>速度优先</em></button>',
    '<button class="rg' + (region === '*' ? ' sel' : '')
      + '" data-rg="*"><b>每个国家</b><em>' + regions.length + ' 个国家各来几个</em></button>']
    .concat(list.map(r => '<button class="rg' + (region === r.code ? ' sel' : '')
      + '" data-rg="' + esc(r.code) + '"><b>' + esc(r.name || r.code) + '</b>'
      + '<em>' + r.available + ' 个空闲 · ' + r.best_speed_mbps.toFixed(0) + ' Mbps</em></button>'))
    .join('');
  updateAvail();
}

function availOf(code){
  if(code === '') return regions.reduce((a, r) => a + r.available, 0);
  if(code === '*') return regions.reduce((a, r) => a + r.available, 0);
  const r = regions.find(x => x.code === code);
  return r ? r.available : 0;
}

function updateAvail(){
  const want = Number($('#count').value) || 0;
  const hint = $('#availhint');
  // 选了"每个国家"时，数量的意思是每国几个，提示要给出总条数
  $('#countlabel').textContent = region === '*' ? '每个国家几个' : '数量';
  if(region === '*'){
    const n = regions.length;
    const total = Math.min(n * want, availOf('*'));
    hint.className = 'hint';
    hint.textContent = n
      ? n + ' 个国家 × ' + want + '，一共 ' + total + ' 条出口'
      : '还没有可用节点';
    $('#go').disabled = !n || !want;
    return;
  }
  const avail = availOf(region);
  hint.textContent = avail ? '可用 ' + avail + ' 个节点' : '这个地区没有空闲节点';
  hint.className = 'hint' + (want > avail ? ' bad' : '');
  if(want > avail && avail) hint.textContent = '只剩 ' + avail + ' 个，将全部使用';
  $('#go').disabled = !avail;
}

// 手动刷新节点列表：调 POST /api/refresh，成功后重拉地区并提示拉到了多少个节点，
// 失败时把错误原样显示出来。
async function refreshNodeList(){
  const btn = $('#rgRefresh');
  if(btn){ btn.disabled = true; btn.textContent = '刷新中…'; }
  try{
    const d = await api('/api/refresh', {method:'POST'});
    regions = await api('/api/regions') || [];
    regionsLoaded = true;
    renderRegions();
    toast('已拉取 ' + (d.count || 0) + ' 个节点');
  }catch(e){ toast(e.message, true); }
  finally{ if(btn){ btn.disabled = false; btn.textContent = '刷新节点列表'; } }
}
$('#rgRefresh').onclick = refreshNodeList;

async function loadWizard(){
  try{
    regions = await api('/api/regions') || [];
    regionsLoaded = true;
    if(!regions.length){
      // 节点池是空的（多半是启动时拉取失败）：自动重试拉一次，别让用户对着空列表发呆
      $('#regions').innerHTML = '<div class="empty small">正在拉取节点…</div>';
      try{
        const d = await api('/api/refresh', {method:'POST'});
        regions = await api('/api/regions') || [];
        if(regions.length) toast('已拉取 ' + (d.count || 0) + ' 个节点');
      }catch(e){ toast('拉取节点失败: ' + e.message, true); }
    }
    renderRegions();
  }catch(e){ toast('读取地区失败: ' + e.message, true); }

}

document.addEventListener('click', e => {
  if(e.target.closest('#newexit') || e.target.closest('#newexit2')){
    openModal('wizard');
    if(!regionsLoaded) loadWizard(); else { renderRegions(); loadWizard(); }
  }
  const rg = e.target.closest('[data-rg]');
  if(rg){
    region = rg.dataset.rg;
    // "每个国家"是批量，默认每国 1 个，免得一点就开出几十条
    if(region === '*' && Number($('#count').value) > 3) $('#count').value = '1';
    renderRegions();
  }
});

$('#rgfilter').oninput = renderRegions;
$('#minus').onclick = () => { step(-1); };
$('#plus').onclick = () => { step(1); };
function step(d){
  const el = $('#count');
  el.value = Math.min(20, Math.max(1, (Number(el.value) || 1) + d));
  updateAvail();
}
$('#count').oninput = updateAvail;

$('#go').onclick = async e => {
  const want = Math.min(Number($('#count').value) || 1, availOf(region) || 1);
  e.target.disabled = true;
  try{
    // 只开出口，不建入站；想让哪些流量走新出口，去「分流规则」里建规则
    await api('/api/provision?count=' + want
      + (region === '*' ? '&every=1' : '&region=' + encodeURIComponent(region)), {method:'POST'});
    closeModal('wizard');
    poll();
  }catch(err){ toast(err.message, true); }
  e.target.disabled = false;
};

// ---- 出口操作 ----
// v1.5.29：出口行按钮只认 #list 里的（renderExits 只写 #list）。admin.js
// 以前在节点弹窗、凭证框里也用了 data-cred，document 级的 closest('[data-cred]')
// 会把那些按钮也当成出口凭据按钮，弹假的“这个出口不在了”。admin.js 那边
// 已改名（data-uuid-rotate / data-cred-act），这里再收窄一层：即使以后
// 哪个页面又冒出同名属性，不在 #list 里也不认。
document.addEventListener('click', async e => {
  const stop = e.target.closest('[data-stop]');
  if(stop && stop.closest('#list')){
    const slot = stop.dataset.stop;
    const exitItem = (view.exits || []).find(x => String(x.slot) === String(slot));
    // 已连通的出口删掉会断掉正在走它的流量：先确认；未连通（连接中/失败/已停止）直接删。
    if(exitItem && exitItem.status === 'up'){
      const name = exitItem.ip || exitItem.label || ('#' + slot);
      if(!(await confirmBox('确定删除已连通的出口 ' + name + '？', true))) return;
    }
    stop.disabled = true;
    try{ await api('/api/stop?slot=' + slot, {method:'POST'}); }
    catch(err){ toast(err.message, true); }
    poll();
    return;
  }
  const swap = e.target.closest('[data-swap]');
  if(swap && swap.closest('#list')){
    swap.disabled = true;
    try{
      await api('/api/swap?slot=' + swap.dataset.swap, {method:'POST'});
      toast('正在换节点');
    }catch(err){ toast(err.message, true); }
    poll();
    return;
  }
  const cred = e.target.closest('[data-cred]');
  if(cred && cred.closest('#list')){ openCred(Number(cred.dataset.cred)); return; }
  const ovpn = e.target.closest('[data-ovpn]');
  if(ovpn && ovpn.closest('#list')){ openExitExport(Number(ovpn.dataset.ovpn), ovpn); return; }
});

$('#stopall').onclick = async e => {
  if(!(await confirmBox('停止全部 ' + view.exits.length + ' 个出口？'))) return;
  const btn = (e && e.currentTarget);
  let fail = 0;
  await withBusy(btn, async () => {
    for(const x of view.exits){
      try{ await api('/api/stop?slot=' + x.slot, {method:'POST'}); }catch(err){ fail++; }
    }
  });
  toast(fail ? ('有 ' + fail + ' 个出口没停掉') : '全部出口已停止', !!fail);
  poll();
};

// ---- 入站详情（只读） ----
async function openDetail(id){
  $('#dbody').innerHTML = '<div class="empty">读取中…</div>';
  openModal('detail');
  try{
    renderDetail(await api('/api/inbounds/detail?id=' + id));
  }catch(err){
    $('#dbody').innerHTML = '<div class="empty">读取失败: ' + esc(err.message) + '</div>';
  }
}

function renderDetail(d){
  $('#dtitle').textContent = d.tag + '　:' + d.port;
  const dusers = d.users || [];
  const rules = (view.rules || []).filter(r => (r.users || []).some(u => dusers.includes(u)));
  const links = d.links || [];
  $('#dbody').innerHTML = '<dl class="kv">'
    + '<dt>协议</dt><dd>' + esc(d.protocol) + '　' + esc(d.network || '')
    +   (d.tls && d.tls !== 'none' ? '　' + esc(d.tls) : '') + '</dd>'
    + '<dt>监听</dt><dd>' + esc(d.listen || '::') + ' :' + d.port + '</dd>'
    + '<dt>来源</dt><dd>' + esc(d.source || '') + '</dd>'
    + '<dt>用户</dt><dd>' + ((d.clients || []).map(c => esc(c.email)).join('、') || '<span class="dim">—</span>') + '</dd>'
    + '<dt>分流</dt><dd>' + (rules.length
        ? rules.map(r => '<button class="chip" data-rule="' + r.id + '">' + esc(r.name || ('规则 #' + r.id)) + '</button>').join(' ')
        : '<span class="dim">没有规则，全部流量按原路由走</span>') + '</dd>'
    + '</dl>'
    + '<div class="chead"><h3>分享链接</h3><span class="count">' + links.length + ' 条</span></div>'
    + (links.length ? links.map(l => '<div class="client"><div class="crow"><span class="spacer"></span>'
        + '<button class="icon" data-copy="' + esc(l) + '" title="复制链接">' + ICON.copy + '</button></div>'
        + '<div class="share">' + esc(l) + '</div></div>').join('')
      : '<div class="empty small">这个协议推不出分享链接</div>');
}

document.addEventListener('click', e => {
  const link = e.target.closest('[data-detail]');
  if(link) openDetail(link.dataset.detail);
});

// ---- 分流规则编辑 ----
let curRule = null;

function rsRow(src, fmt){
  return '<div class="rsrow"><input type="text" class="rssrc" spellcheck="false"'
    + ' placeholder="geosite:netflix / geoip:jp / https://…/x.srs" value="' + esc(src || '') + '">'
    + '<select class="rsfmt"><option value="">自动</option>'
    + '<option value="binary"' + (fmt === 'binary' ? ' selected' : '') + '>binary</option>'
    + '<option value="source"' + (fmt === 'source' ? ' selected' : '') + '>source</option></select>'
    + '<button class="icon danger" data-rsdel="1" title="移除">' + ICON.trash + '</button></div>';
}

function syncRuleForm(){
  const all = $('#rall').checked;
  $('#rconds').style.opacity = all ? '.4' : '';
  $('#rconds').querySelectorAll('input,textarea,select,button').forEach(x => { x.disabled = all; });
}
$('#rall').onchange = syncRuleForm;

function openRule(id, exitHost){
  const r = id ? (view.rules || []).find(x => x.id === Number(id)) : null;
  if(id && !r){ toast('这条规则不在了', true); return; }
  curRule = r;
  $('#rtitle').textContent = r ? '编辑分流规则' : '新建分流规则';
  $('#rname').value = r ? (r.name || '') : '';

  // 所有入站里的用户名（去重），后面标出它在哪些入站里
  const sel = new Set(r ? (r.users || []) : []);
  const umap = new Map();
  (view.inbounds || []).forEach(i => (i.users || []).forEach(u => {
    if(!umap.has(u)) umap.set(u, []);
    umap.get(u).push(i.tag);
  }));
  const missing = r ? (r.missing_users || []) : [];
  $('#rins').innerHTML = (umap.size || missing.length)
    ? Array.from(umap.entries()).map(([u, tags]) => '<label class="chk"><input type="checkbox" value="' + esc(u) + '"'
        + (sel.has(u) ? ' checked' : '') + '> ' + esc(u)
        + ' <span class="dim">' + esc(tags.join(', ')) + '</span></label>').join('')
      + missing.map(t => '<label class="chk" title="配置目录里的入站已经没有这个用户，保存时会去掉">'
        + '<input type="checkbox" disabled> <s>' + esc(t) + '</s></label>').join('')
    : '<span class="dim">配置目录里的入站还没有用户</span>';

  // 整节点匹配（inbound_tags）：列出所有可用入站（兼容既有 WireGuard 标签，
  // 非 WG 入站也能整节点绑定出站，保存时不丢非 WG 的 inbound_tags）。
  const allInbounds = (view.inbounds || []);
  const tagSel = new Set(r ? (r.inbound_tags || []) : []);
  const tagMissing = r ? (r.missing_inbound_tags || []) : [];
  $('#rwgwrap').hidden = !(allInbounds.length || tagMissing.length);
  $('#rwg').innerHTML = allInbounds.map(i => '<label class="chk"><input type="checkbox" value="' + esc(i.tag) + '"'
      + (tagSel.has(i.tag) ? ' checked' : '') + '> ' + esc(i.tag)
      + ' <span class="dim">:' + i.port + ' ' + esc(i.protocol || '') + '</span></label>').join('')
    + tagMissing.map(t => '<label class="chk" title="这个节点已经删了，保存时会去掉">'
      + '<input type="checkbox" disabled> <s>' + esc(t) + '</s></label>').join('');

  // 目标：fanout 的出口，或配置目录里已有的出站 / 端点。value 带前缀区分两类
  const exits = view.exits || [];
  let eopts = exits.map(e => '<option value="exit:' + esc(e.host) + '"'
    + (r && r.target !== 'outbound' && r.exit_host === e.host ? ' selected' : '') + '>'
    + esc((e.label || e.host)
      + (e.exit_ip && !(e.label || '').includes(e.exit_ip) ? ' · 出口 ' + e.exit_ip : '')
      + ' · ' + (STATUS[e.status] || e.status))
    + '</option>').join('');
  if(r && r.target !== 'outbound' && r.exit_state === 'gone'){
    eopts = '<option value="exit:' + esc(r.exit) + '" selected>（已停掉）' + esc(r.exit) + '</option>' + eopts;
  }
  const outs = view.outbounds || [];
  let oopts = outs.map(o => '<option value="out:' + esc(o.tag) + '"'
    + (r && r.outbound === o.tag ? ' selected' : '') + '>'
    + esc(o.tag + ' · ' + o.type + (o.endpoint ? ' 端点' : '') + ' · ' + o.file) + '</option>').join('');
  if(r && r.target === 'outbound' && r.exit_state === 'gone'){
    oopts = '<option value="out:' + esc(r.outbound) + '" selected>（已不存在）' + esc(r.outbound) + '</option>' + oopts;
  }
  $('#rexit').innerHTML = (eopts ? '<optgroup label="fanout 出口">' + eopts + '</optgroup>' : '')
    + (oopts ? '<optgroup label="已有出站">' + oopts + '</optgroup>' : '')
    || '<option value="">还没有出口，先新建出口</option>';
  if(!r && exitHost) $('#rexit').value = 'exit:' + exitHost;

  // 已有规则集：配置目录里别的文件定义的 route.rule_set，直接按 tag 引用
  const lsel = new Set(r ? (r.local_rule_sets || []) : []);
  const lsets = view.rule_sets || [];
  const lmiss = r ? (r.missing_rule_sets || []) : [];
  $('#rlocal').innerHTML = (lsets.length || lmiss.length)
    ? lsets.map(x => '<label class="chk" title="来自 ' + esc(x.file || '') + '"><input type="checkbox" value="' + esc(x.tag) + '"'
        + (lsel.has(x.tag) ? ' checked' : '') + '> ' + esc(x.tag)
        + ' <span class="dim">' + esc(x.type || '') + '</span></label>').join('')
      + lmiss.map(t => '<label class="chk" title="配置目录里已经没有这个规则集，保存时会去掉">'
        + '<input type="checkbox" disabled> <s>' + esc(t) + '</s></label>').join('')
    : '<span class="dim">配置目录里没有定义规则集</span>';

  $('#rall').checked = !!(r && r.all);
  $('#rdomains').value = r ? (r.domains || []).join('\n') : '';
  $('#rsets').innerHTML = (r ? (r.rule_sets || []) : []).map(x => rsRow(x.source, x.format)).join('');
  $('#rresolve').checked = !!(r && r.resolve_ip);
  $('#renabled').checked = r ? !!r.enabled : true;
  $('#rhint').textContent = '';
  $('#rhint').className = 'count';
  syncRuleForm();
  openModal('rulebox');
}

$('#rsadd').onclick = () => {
  $('#rsets').insertAdjacentHTML('beforeend', rsRow('', ''));
  // v1.5.23：新插的行里有 .rsfmt select，不能只靠 MutationObserver 异步补——
  // 这里同步增强，点开就是深色 dsel 菜单，不留原生下拉出现的窗口。
  if(typeof dselSyncAll === 'function') dselSyncAll($('#rsets'));
};

$('#rsave').onclick = async e => {
  const all = $('#rall').checked;
  const body = {
    id: curRule ? curRule.id : 0,
    name: $('#rname').value.trim(),
    enabled: $('#renabled').checked,
    users: Array.from(document.querySelectorAll('#rins input:checked:not(:disabled)')).map(x => x.value),
    inbound_tags: Array.from(document.querySelectorAll('#rwg input:checked:not(:disabled)')).map(x => x.value),
    exit: $('#rexit').value.startsWith('exit:') ? $('#rexit').value.slice(5) : '',
    outbound: $('#rexit').value.startsWith('out:') ? $('#rexit').value.slice(4) : '',
    all: all,
    domains: all ? '' : $('#rdomains').value,
    rule_sets: all ? [] : Array.from(document.querySelectorAll('#rsets .rsrow')).map(row => ({
      source: row.querySelector('.rssrc').value.trim(),
      format: row.querySelector('.rsfmt').value,
    })).filter(x => x.source),
    local_rule_sets: all ? [] : Array.from(document.querySelectorAll('#rlocal input:checked:not(:disabled)')).map(x => x.value),
    resolve_ip: !all && $('#rresolve').checked,
  };
  const btn = e.target.closest('button');
  btn.disabled = true;
  $('#rhint').className = 'count';
  $('#rhint').textContent = body.rule_sets.length ? '正在下载校验规则集…'
    : (body.outbound === 'warp-40000' && body.enabled ? '保存中…（warp 出站没装后端时会自动安装，可能要等几秒）' : '保存中…');
  try{
    const saved = await api('/api/rules/save', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body),
    });
    toast(saved && saved.notice ? '已保存。' + saved.notice : '已保存');
    closeModal('rulebox');
    poll();
  }catch(err){
    // 规则的报错常常很长（规则集地址、校验失败原因），留在弹窗里让人看全
    $('#rhint').className = 'count hint bad';
    $('#rhint').textContent = err.message;
  }
  btn.disabled = false;
};

document.addEventListener('click', async e => {
  if(e.target.closest('#newrule')){ openRule(0); return; }
  const nr = e.target.closest('[data-newrule]');
  if(nr){ closeModal('detail'); openRule(0, nr.dataset.newrule); return; }
  const rsdel = e.target.closest('[data-rsdel]');
  if(rsdel){ rsdel.closest('.rsrow').remove(); return; }
  const ed = e.target.closest('[data-rule]');
  if(ed){ closeModal('detail'); openRule(ed.dataset.rule); return; }

  const mv = e.target.closest('[data-rmove]');
  if(mv){
    mv.disabled = true;
    try{ await api('/api/rules/move?id=' + mv.dataset.rmove + '&dir=' + mv.dataset.dir, {method:'POST'}); }
    catch(err){ toast(err.message, true); }
    poll();
    return;
  }
  const en = e.target.closest('[data-renable]');
  if(en){
    en.disabled = true;
    try{
      await api('/api/rules/enable?id=' + en.dataset.renable + '&on=' + en.dataset.on, {method:'POST'});
      toast(en.dataset.on === '1' ? '已启用' : '已停用');
    }catch(err){ toast(err.message, true); }
    poll();
    return;
  }
  const del = e.target.closest('[data-rdel]');
  if(del){
    if(!(await confirmBox('删除分流规则「' + del.dataset.name + '」？'))) return;
    del.disabled = true;
    try{
      await api('/api/rules/delete?id=' + del.dataset.rdel, {method:'POST'});
      toast('已删除');
    }catch(err){ toast(err.message, true); }
    poll();
  }
});

document.addEventListener('click', e => {
  const c = e.target.closest('[data-copy]');
  if(c) copy(c.dataset.copy);
});

// ---- SOCKS5 凭据 ----
let curCred = null;

function socksURL(host, port, user, pass){
  if(!user) return 'socks5://' + host + ':' + port;
  return 'socks5://' + user + ':' + pass + '@' + host + ':' + port;
}

// SOCKS5 端口监听在母机（跑 fanout 的这台服务器）上，客户端要连的是母机的
// 公网 IPv4，流量再从出口 IP 出去。出口 IP 是"出去以后"的地址，不能当连接地址。
// public_ip 是后端探测到的母机公网地址；探测不到才退回访问面板用的主机名。
function credHost(e){
  return view.public_ip || location.hostname || e.host;
}

function openCred(slot){
  const e = view.exits.find(x => x.slot === slot);
  if(!e){ toast('这个出口不在了', true); return; }
  curCred = {slot: slot, port: e.port, host: credHost(e)};
  $('#crtitle').textContent = (e.country || e.region) + ' · :' + e.port;
  $('#cruser').value = e.socks_user || '';
  $('#crpass').value = e.socks_pass || '';
  refreshCredURL();
  openModal('credbox');
}

function refreshCredURL(){
  if(!curCred) return;
  $('#crurl').textContent = socksURL(curCred.host, curCred.port,
    $('#cruser').value.trim(), $('#crpass').value.trim());
}
$('#cruser').oninput = refreshCredURL;
$('#crpass').oninput = refreshCredURL;

$('#crrand').onclick = () => {
  // 客户端和服务端都要能识别，只用无歧义、无需转义的字符
  const abc = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const gen = n => Array.from(crypto.getRandomValues(new Uint8Array(n)))
    .map(v => abc[v % abc.length]).join('');
  $('#cruser').value = 'fo' + gen(6);
  $('#crpass').value = gen(14);
  refreshCredURL();
};

$('#crcopy').onclick = () => { copy($('#crurl').textContent); };

$('#crsave').onclick = async e => {
  if(!curCred) return;
  const btn = e.target; btn.disabled = true;
  const q = new URLSearchParams({
    slot: curCred.slot,
    user: $('#cruser').value.trim(),
    pass: $('#crpass').value.trim(),
  });
  try{
    const r = await api('/api/cred?' + q, {method:'POST'});
    $('#cruser').value = r.user;
    $('#crpass').value = r.pass;
    refreshCredURL();
    toast('已保存，立即生效');
    poll();
  }catch(err){ toast(err.message, true); }
  btn.disabled = false;
};

// ---- 出口导出到手机 ----
// 手机直连出口，流量不经过服务器：下载 .ovpn 用 Throne / OpenVPN Connect /
// OpenVPN for Android 打开，或复制配置文本粘贴导入。不给分享链接和二维码——
// v1.7.32 的 ovpn 链接没有客户端认（Throne 实测 Unsupported link type），整份配置
// 约 5KB（含证书）也超出二维码容量。
let curOvpn = null;

async function openExitExport(slot, btn){
  if(btn) btn.disabled = true;
  let d;
  try{ d = await api('/api/exits/export?slot=' + slot); }
  catch(err){ toast(err.message, true); if(btn) btn.disabled = false; return; }
  if(btn) btn.disabled = false;
  curOvpn = d;
  $('#ovtitle').textContent = d.name || '';
  $('#ovtext').value = d.config || '';
  openModal('ovpnbox');
}

$('#ovdl').onclick = () => {
  if(!curOvpn) return;
  const blob = new Blob([curOvpn.config], {type: 'application/x-openvpn-profile'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = curOvpn.file_name || 'exit.ovpn';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  toast('已下载 ' + a.download);
};
$('#ovcopy').onclick = () => { if(curOvpn) copy(curOvpn.config, '配置已复制'); };

// ---- 设置：改密码 / 改路径 / 改端口 / 改本地监听 ----
let curSettings = null;

// 后端只有 sing-box 一种，设置里只显示它的状态
async function loadBackendModes(){
  const hint = $('#setBackendHint');
  try{
    const m = await api('/api/backend');
    hint.hidden = !!m.available;
    hint.textContent = m.available ? '' : ('sing-box 不可用：' + (m.reason || ''));
  }catch(err){ hint.hidden = false; hint.textContent = err.message; }
}

function renderTOTP(on){
  $('#totpState').innerHTML = on ? '<span class="badge ok">已开启</span>' : '<span class="badge">未开启</span>';
  $('#totpBegin').hidden = on;
  $('#totpOff').hidden = !on;
  $('#totpConfirm').hidden = true;
  $('#totpSetup').hidden = true;
  $('#totpCode').value = '';
}
$('#totpBegin').onclick = async e => { const btn = (e && e.currentTarget); if(btn) btn.disabled = true;
  try{
    const d = await api('/api/settings/totp', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'begin'})});
    $('#totpSecret').textContent = d.secret;
    $('#totpLink').href = d.uri;
    $('#totpSetup').hidden = false;
    $('#totpBegin').hidden = true;
    $('#totpConfirm').hidden = false;
    $('#totpCode').focus();
  }catch(err){ toast(err.message, true); }
  finally{ if(btn) btn.disabled = false; }
};
$('#totpConfirm').onclick = async e => {
  const btn = (e && e.currentTarget); if(btn) btn.disabled = true;
  try{
    await api('/api/settings/totp', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'confirm', code: $('#totpCode').value.trim()})});
    renderTOTP(true); toast('两步验证已开启，其他浏览器已下线');
  }catch(err){ toast(err.message, true); }
  finally{ if(btn) btn.disabled = false; }
};
$('#totpOff').onclick = async e => {
  const code = $('#totpCode').value.trim();
  if(!code){ toast('先填当前的 6 位验证码', true); return; }
  const btn = (e && e.currentTarget); if(btn) btn.disabled = true;
  try{
    await api('/api/settings/totp', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'disable', code})});
    renderTOTP(false); toast('两步验证已关闭');
  }catch(err){ toast(err.message, true); }
  finally{ if(btn) btn.disabled = false; }
};
// ---- 通行密钥：列表 / 添加（口令或验证码再确认）/ 删除 ----
var pkTOTP = false;
function pkDay(ts, withTime){
  if(!ts) return '';
  const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
  const day = d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  return withTime ? day + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) : day;
}
function pkRowHTML(k, host){
  const other = host && k.rp_id && k.rp_id !== host;
  return '<div class="urow pkrow" style="margin-bottom:6px">'
    + '<span style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><b>' + esc(k.name) + '</b>'
    + (other ? ' <span class="dim">' + esc(k.rp_id) + '</span>' : '') + '<br>'
    + '<span class="dim" style="font-size:11px">添加 ' + esc(pkDay(k.created)) + ' · '
    + (k.last_used ? '最后使用 ' + esc(pkDay(k.last_used, true)) : '未使用') + '</span></span>'
    + '<button class="danger" data-pkdel="' + esc(k.id) + '" data-pkname="' + esc(k.name) + '">删除</button></div>';
}
function renderPasskeys(d){
  const keys = (d && d.keys) || [];
  const st = pkState() || (d && d.ok === false ? (d.error || '需用域名访问') : '');
  $('#pkList').innerHTML = keys.map(k => pkRowHTML(k, d.host)).join('');
  $('#pkState').textContent = st || (keys.length ? keys.length + ' 个' : '');
  $('#pkAdd').disabled = !!st;
  $('#pkName').disabled = !!st;
  $('#pkConfirmRow').hidden = true;
  $('#pkPw').value = ''; $('#pkCode').value = '';
}
async function loadPasskeys(){
  try{ renderPasskeys(await api('/api/settings/passkeys')); }
  catch(err){ $('#pkState').textContent = err.message; }
}
$('#pkAdd').onclick = () => {
  if(pkState()) return toast(pkState(), true);
  $('#pkConfirmRow').hidden = false;
  $('#pkCode').hidden = !pkTOTP;
  try{ $('#pkPw').focus(); }catch(e){}
};
async function pkAddGo(){
  const go = $('#pkGo');
  if(go.disabled) return;
  const pw = $('#pkPw').value, code = $('#pkCode').value.trim();
  if(!pw && !code) return toast(pkTOTP ? '填口令或验证码' : '填口令', true);
  go.disabled = true;
  try{
    await pkRegister($('#pkName').value.trim(), pw, code);
    $('#pkName').value = '';
    toast('已添加');
    await loadPasskeys();
  }catch(e){ toast(pkErrMsg(e), true); }
  finally{
    go.disabled = false;
    $('#pkPw').value = ''; $('#pkCode').value = '';
  }
}
$('#pkGo').onclick = pkAddGo;
$('#pkList').onclick = async e => {
  const b = e.target && e.target.closest ? e.target.closest('[data-pkdel]') : null;
  if(!b) return;
  if(!(await confirmBox('删除通行密钥「' + (b.dataset.pkname || '') + '」？'))) return;
  try{
    renderPasskeys(await withBusy(b, () => api('/api/settings/passkeys', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'delete', id: b.dataset.pkdel})})));
    toast('已删除');
  }catch(err){ toast(err.message, true); }
};
$('#sessKick').onclick = async e => {
  try{
    const d = await withBusy((e && e.currentTarget), () => api('/api/settings/sessions', {method:'POST'}));
    $('#sessCount').textContent = '当前 ' + d.sessions + ' 个';
    toast('其他浏览器已下线');
  }catch(err){ toast(err.message, true); }
};
$('#logoutBtn').onclick = async () => {
  if(!(await confirmBox('退出登录？'))) return;
  try{ await fetch('logout', {method:'POST'}); }catch(e){}
  location.reload();
};

$('#settingsBtn').onclick = async () => {
  // v1.7.21：点「设置」先过 12 小时安全验证，验完自动打开（已验过就直接开）
  if(!(await requireUnlock())) return;
  $('#setPw').value = '';
  $('#setPath').value = '';
  $('#setPathHint').textContent = '读取中…';
  openModal('settings');
  loadBackendModes();
  loadPasskeys();
  loadPanelRegion();
  try{
    const s = await api('/api/settings');
    curSettings = s;
    $('#setPath').value = (s.base_path || '').replace(/^\//, '');
    $('#setUser').value = s.username || '';
    renderTOTP(!!s.totp);
    pkTOTP = !!s.totp;
    $('#sessCount').textContent = '当前 ' + (s.sessions || 1) + ' 个';
    $('#setPort').value = s.port || '';
    $('#setResi').checked = s.residential_only !== false;
    $('#setPathHint').textContent = '界面挂在这个路径下，扫端口的探不到。只能用字母数字和 - _。';
    $('#updCur').textContent = s.version || '-';
    $('#updLatest').textContent = '';
    $('#updNotes').hidden = true;
    $('#updApply').hidden = true;
    $('#updCheck').disabled = false;
    $('#updCheck').textContent = '检查更新';
  }catch(err){ $('#setPathHint').textContent = '读取失败: ' + err.message; }
};

// 检查更新：问后端 GitHub 最新版，有新版就亮出更新按钮和更新内容
$('#updCheck').onclick = async e => {
  e.target.disabled = true;
  e.target.textContent = '检查中…';
  try{
    const u = await api('/api/update/check');
    $('#updCur').textContent = u.current || '-';
    if(u.has_update){
      $('#updLatest').textContent = '有新版本 ' + u.latest;
      $('#updApplyVer').textContent = u.latest;
      $('#updApply').hidden = false;
      $('#updNotes').textContent = u.notes || '（这个版本没写更新说明）';
      $('#updNotes').hidden = false;
    } else {
      $('#updLatest').textContent = '已是最新';
      $('#updApply').hidden = true;
      $('#updNotes').hidden = true;
    }
  }catch(err){ toast(err.message, true); }
  e.target.disabled = false;
  e.target.textContent = '检查更新';
};

// 一键更新：后端下载替换二进制并重启服务，进程重启期间界面会短暂断连
$('#updApply').onclick = async e => {
  if(!(await confirmBox('更新到 ' + $('#updApplyVer').textContent + '？服务会重启，界面会短暂断开。'))) return;
  e.target.disabled = true;
  e.target.textContent = '更新中…';
  try{
    const r = await api('/api/update/apply', {method:'POST'});
    if(r.restarting){
      $('#updNotes').textContent = '已下载新版本，服务正在重启，几秒后刷新页面即可。';
      $('#updNotes').hidden = false;
      toast('更新中，服务重启后刷新页面');
      // 给服务重启留点时间再自动刷新
      setTimeout(() => location.reload(), 6000);
    } else {
      toast(r.message || '已是最新版');
      e.target.disabled = false;
      e.target.textContent = '更新到 ' + $('#updApplyVer').textContent;
    }
  }catch(err){
    toast(err.message, true);
    e.target.disabled = false;
    e.target.textContent = '更新到 ' + $('#updApplyVer').textContent;
  }
};

// 面板访问地区（/api/settings/panel-region）：勾选省份保存后，只有这些
// 省份的 IP 能打开面板；不选 = 关闭。无离线库才先更新再保存，当前 IP 不在
// 允许省份时后端回 need_confirm，确认后带 confirm 重发。
var PANEL_PROVINCES = ['北京','天津','河北','山西','内蒙古','辽宁','吉林','黑龙江','上海','江苏','浙江','安徽','福建','江西','山东','河南','湖北','湖南','广东','广西','海南','重庆','四川','贵州','云南','西藏','陕西','甘肃','青海','宁夏','新疆','香港','澳门','台湾'];
var panelRegionSel = new Set();
function renderPanelRegion(d){
  panelRegionSel = new Set(d.provinces || []);
  $('#panelRegionState').textContent = panelRegionSel.size ? '仅允许 ' + Array.from(panelRegionSel).join('、') : '未开启';
  const where = d.current_country === 'FOREIGN' ? '境外' : (d.current_province || '未知地区');
  $('#panelRegionCur').textContent = '当前 IP ' + (d.current_ip || '-') + '（' + where + '）'
    + (d.db_loaded ? '' : ' · 离线分省库未加载，限制暂不生效');
  $('#panelRegionGrid').innerHTML = PANEL_PROVINCES.map(p =>
    '<button class="pchip' + (panelRegionSel.has(p) ? ' on' : '') + '" data-pprov="' + p + '">' + p + '</button>').join('');
  document.querySelectorAll('#panelRegionGrid [data-pprov]').forEach(b => {
    b.onclick = () => {
      const p = b.dataset.pprov;
      if(panelRegionSel.has(p)) panelRegionSel.delete(p); else panelRegionSel.add(p);
      b.classList.toggle('on', panelRegionSel.has(p));
    };
  });
}
async function loadPanelRegion(){
  try{ renderPanelRegion(await api('/api/settings/panel-region')); }
  catch(err){ $('#panelRegionCur').textContent = '读取失败: ' + err.message; }
}
$('#panelRegionSave').onclick = async e => {
  const btn = e.currentTarget;
  const provinces = Array.from(panelRegionSel);
  const save = confirm => api('/api/settings/panel-region', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({provinces, confirm: !!confirm}),
  });
  btn.disabled = true;
  btn.textContent = '保存中…';
  try{
    let d;
    try{ d = await save(false); }
    catch(err){
      if(err && err.data && err.data.need_confirm){
        const where = err.data.current_country === 'FOREIGN' ? '境外' : (err.data.current_province || '未知地区');
        btn.textContent = '保存地区限制';
        if(!(await confirmBox('你当前 IP ' + err.data.current_ip + '（' + where + '）不在允许省份，保存后你自己也打不开面板，要靠 SSH 菜单清除。仍要保存？'))){
          btn.disabled = false; return;
        }
        d = await save(true);
      } else throw err;
    }
    renderPanelRegion(d);
    const pw = (d && d.warnings) || [];
    toast((provinces.length ? '面板地区限制已保存' : '面板地区限制已关闭') + (pw.length ? '；警告：' + pw.join('；') : ''), !!pw.length);
  }catch(err){ toast(err.message, true); }
  btn.disabled = false;
  btn.textContent = '保存地区限制';
};

$('#setSave').onclick = async e => {
  e.target.disabled = true;
  const body = {};
  const pw = $('#setPw').value.trim();
  if(pw) body.password = pw;
  const un = $('#setUser').value.trim();
  if(un && curSettings && un !== curSettings.username) body.username = un;
  body.base_path = $('#setPath').value.trim();
  const port = parseInt($('#setPort').value.trim(), 10);
  if(port) body.port = port;
  body.residential_only = $('#setResi').checked;

  const portChanged = curSettings && port !== curSettings.port;

  try{
    await api('/api/settings', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body),
    });
    if(portChanged){
      toast('端口已切换');
      setTimeout(() => location.reload(), 1500);
    } else {
      toast('已保存');
      // 路径可能变了，重新加载到新路径下
      const np = body.base_path;
      const cur = (curSettings && curSettings.base_path || '').replace(/^\//, '');
      if(np !== cur){
        location.href = location.protocol + '//' + location.host
          + (np ? '/' + np : '') + '/';
        return;
      }
      closeModal('settings');
      poll();
    }
  }catch(err){ toast(err.message, true); }
  e.target.disabled = false;
};

// 切 VPS：上一台的出口 / 规则 / 用户 / VPN Gate 节点池先清掉。
// 新 VPS 的数据回来之前界面按「读取中」显示，不能留着上一台的内容
// （切到一台离线的 VPS 时更明显：旧列表会一直挂在那儿）。
function srvClearView(){
  const tab = (typeof curTab !== 'undefined') ? curTab : '';
  view = {exits: [], inbounds: [], rules: [], panel: '', backend: '', public_ip: ''};
  viewStale = true;
  users = {users: [], traffic_ready: false, speed_ready: false};
  curUser = '';
  regions = []; region = ''; regionsLoaded = false;
  const p = $('#panel'); if(p) p.textContent = '';
  if(tab === 'tunnels'){
    if($('#list')) $('#list').innerHTML = '<div class="empty">读取中…</div>';
    if($('#rules')) $('#rules').innerHTML = '<div class="empty small">读取中…</div>';
    if($('#ecount')) $('#ecount').textContent = '';
    if($('#rcount')) $('#rcount').textContent = '';
  }
}

poll();
// v1.7.2：标签页切到后台就不轮询（省面板 CPU）；切回来立刻刷新一次
setInterval(() => { if(!document.hidden) poll(); }, 3000);
document.addEventListener('visibilitychange', () => { if(!document.hidden) poll(); });
