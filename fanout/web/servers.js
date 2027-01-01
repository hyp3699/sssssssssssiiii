/* 多 VPS：顶部切换器、VPS 管理弹窗（卡片、添加、修改、终端入口）、添加入站时多选 VPS。
   依赖 app.js 的 $ / api / esc / toast / srvCur / srvOpts / openModal，
   admin.js 的 postJSON / confirmBox / promptBox / loadPane / curTab。 */

var srvList = [{id: 'local', name: '本机', online: true}];

function srvName(id){
  const s = srvList.find(x => x.id === id);
  return s ? s.name : id;
}

function fmtUptime(sec){
  sec = Number(sec) || 0;
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if(d) return d + '天' + h + '时';
  if(h) return h + '时' + m + '分';
  return m + '分';
}

function srvBytes(n){
  n = Number(n) || 0;
  const u = ['B', 'K', 'M', 'G', 'T'];
  let i = 0;
  while(n >= 1024 && i < u.length - 1){ n /= 1024; i++; }
  return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + u[i];
}

function fmtRate(n){ return srvBytes(n) + '/s'; }

// 状态：在线 / 面板未运行 / 离线（带原因）
function srvState(s){
  if(s.online) return {cls: 'ok', text: '在线'};
  if(s.panel_down) return {cls: 'warn', text: '面板未运行'};
  return {cls: 'bad', text: s.error || '离线'};
}

// 卡片固定五行：名称+状态 / 服务 / CPU 内存 磁盘 / 网络 流量 运行 / 24h 平均。不显示地址、主机名、版本。
var SRV_PATH = {direct: '直连', rev: '反向'};
var SRV_SVC = ['sing-box', 'nginx', 'fanout', '防火墙'];
var SRV_FW = ['ufw', 'firewalld', 'nftables', 'iptables', '防火墙'];

function srvChips(i){
  const list = (i && i.services) || [];
  const run = {}, block = {};
  list.forEach(x => {
    const k = SRV_FW.includes(x.name) ? '防火墙' : x.name;
    run[k] = !!x.running;
    if(k === '防火墙' && typeof x.blocking === 'boolean') block[k] = x.blocking;
  });
  if(i && !('sing-box' in run) && i.singbox_running !== undefined) run['sing-box'] = !!i.singbox_running;
  return SRV_SVC.map(n => {
    if(!(n in run)) return '<span class="badge">' + esc(n) + ' -</span>';
    // v1.7.4：防火墙服务在跑但没设拦截规则（nftables input 策略 accept、ufw 没启用）
    // 不报「运行」，显示红色「未拦截」；老版本子机没这个字段，仍按运行/停止。
    if(n === '防火墙' && block[n] === false) return '<span class="badge bad">' + esc(n) + ' 未拦截</span>';
    return '<span class="badge ' + (run[n] ? 'ok' : 'bad') + '">' + esc(n) + ' ' + (run[n] ? '运行' : '停止') + '</span>';
  }).join('');
}

function srvStats(i, s){
  const cell = (k, v) => '<div class="st"><span>' + k + '</span><b>' + v + '</b></div>';
  let cpu = '-', mem = '-', disk = '-', net = '-', tot = '-', up = '-';
  if(i){
    if(i.cpu !== undefined) cpu = esc(i.cpu) + '%' + (i.cores ? ' · ' + esc(i.cores) + '核' : '');
    if(i.mem_total) mem = srvBytes(i.mem_used) + '/' + srvBytes(i.mem_total);
    else if(i.mem !== undefined) mem = esc(i.mem) + '%';
    if(i.disk_total) disk = srvBytes(i.disk_used) + '/' + srvBytes(i.disk_total);
    if(i.net_tx_rate !== undefined || i.net_rx_rate !== undefined) net = '↑' + fmtRate(i.net_tx_rate) + ' ↓' + fmtRate(i.net_rx_rate);
    if(i.net_tx !== undefined || i.net_rx !== undefined) tot = '↑' + srvBytes(i.net_tx) + ' ↓' + srvBytes(i.net_rx);
    if(i.uptime !== undefined) up = esc(fmtUptime(i.uptime));
  }
  return '<div class="srvstats">' + cell('CPU', cpu) + cell('内存', mem) + cell('磁盘', disk) + '</div>'
    + '<div class="srvstats">' + cell('网络', net) + cell('流量', tot) + cell('运行', up) + '</div>'
    + srvAvg24(i, s);
}

// 24h 平均一行（v1.10.19，v1.10.22 起滚动窗口每 5 分钟更新）：
// 卡片只显示「CPU x% 详情 · 内存 x% 详情」，总量/更新时刻/不足24h
// 只放详情弹窗。老 agent 没 avg24 显示等待更新，旧版 agent 仍是每日值，
// 点详情同样提示等待更新，不显示假数据。
function srvAvg24(i, s){
  const id = esc((s && s.id) || 'local');
  const btn = kind => ' <button class="srvdetail" data-usagedetail="' + kind + '" data-srv="' + id + '">详情</button>';
  let v;
  if(i && i.avg24){
    const a = i.avg24;
    v = 'CPU ' + (a.cpu_known ? esc(a.cpu) + '%' : '--') + btn('cpu')
      + ' · 内存 ' + esc(a.mem) + '%' + btn('mem');
  }else if(i){
    v = '--（等待 agent 更新）' + btn('cpu');
  }else{
    v = '--';
  }
  const g = i && i.cpu_guard;
  const over = !!(g && g.over);
  let top = '';
  if(over && Array.isArray(g.top) && g.top.length){
    top = '<div class="srvavg bad"><span>占用最高</span><b>'
      + g.top.map(p => esc(p.name) + ' ' + esc(p.cpu) + '%').join(' · ') + '</b></div>';
  }
  return '<div class="srvavg' + (over ? ' bad' : '') + '"><span>24h平均</span><b>' + v
    + (over ? ' <span class="badge bad">超提醒线</span>' : '') + '</b></div>' + top;
}

// 程序级 24h 平均详情弹窗：点开才按需拉，不进心跳。
var srvUsageID = '', srvUsageKind = 'cpu', srvUsageSeq = 0;
async function openUsageDetail(id, kind){
  srvUsageID = id; srvUsageKind = kind === 'mem' ? 'mem' : 'cpu';
  const seq = ++srvUsageSeq;
  const title = $('#srvUsageTitle'), body = $('#srvUsageBody'), retry = $('#srvUsageRetry');
  if(title) title.textContent = srvName(id) + ' · ' + (srvUsageKind === 'mem' ? '内存' : 'CPU') + ' 24h平均详情';
  if(body) body.innerHTML = '<div class="dim">加载中…</div>';
  if(retry) retry.hidden = true;
  openModal('srvusage');
  let d;
  try{ d = await postJSON('/api/servers/usage-detail', {id, kind: srvUsageKind}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  if(seq !== srvUsageSeq) return; // 已切到别的弹窗/重试
  if(!body) return;
  if(!d || d.error){
    body.innerHTML = '<div class="bad">' + esc((d && d.error) || '请求失败') + '</div>';
    if(retry) retry.hidden = false;
    return;
  }
  const list = (srvUsageKind === 'mem' ? d.mem : d.cpu) || [];
  let html = '';
  if(d.partial) html += '<div class="dim">不足24h，按已有 ' + esc(d.hours || 0) + ' 小时平均</div>';
  else if(d.updated) html += '<div class="dim">' + esc(d.updated) + ' 更新</div>';
  if(srvUsageKind === 'mem' && d.mem_total) html += '<div class="dim">整机内存平均 ' + esc(d.mem_avg || 0) + '%（'
    + esc(srvBytes(d.mem_used_avg)) + '/' + esc(srvBytes(d.mem_total)) + '）</div>';
  if(srvUsageKind === 'cpu' && d.cpu_avg) html += '<div class="dim">整机 CPU 平均 ' + esc(d.cpu_avg) + '%</div>';
  if(!list.length){
    html += '<div class="dim">暂无程序数据，等采样攒够再看</div>';
  }else if(srvUsageKind === 'mem'){
    html += list.map(p => '<div class="usagerow"><span>' + esc(p.name) + '</span><b class="usageval"><i>'
      + esc(srvBytes(p.rss)) + '</i><em>·</em><i>' + esc(p.mem_pct) + '%</i></b></div>').join('');
    html += '<div class="dim">各程序内存按 PSS 平均（共享页分摊不重复计）；合计小于整机已用属正常（缓存与内核占用不算在程序头上）</div>';
  }else{
    html += list.map(p => '<div class="usagerow"><span>' + esc(p.name) + '</span><b class="usageval"><i>'
      + esc(p.cpu) + '%</i></b></div>').join('');
    html += '<div class="dim">各程序占整机 CPU 平均；合计小于整机平均属正常（steal/内核不在程序头上，间隔内启动又退出的短命进程也漏计）</div>';
  }
  body.innerHTML = html;
}

function srvRowHTML(s){
  const local = s.id === 'local';
  const termOn = !!(s.info && s.info.terminal);
  const st = srvState(s);
  const termBtn = s.online && termOn ? '<button data-term="' + esc(s.id) + '">终端</button>' : '';
  const acts = local
    ? '<div class="acts">' + termBtn + '<button data-srvedit="local">修改</button><button data-termlocal="' + (termOn ? '0' : '1') + '">' + (termOn ? '关闭终端' : '开启终端') + '</button></div>'
    : '<div class="acts">' + termBtn
    + '<button data-srvedit="' + esc(s.id) + '">修改</button>'
    + '<button data-srvtest="' + esc(s.id) + '">测试</button>'
    + '<button class="danger" data-srvdel="' + esc(s.id) + '">删除</button></div>';
  return '<div class="card srvrow' + (s.id === srvCur ? ' cur' : '') + '">'
    + '<div class="srvtop"><span class="dot' + (s.online ? ' up' : (s.panel_down ? ' warn' : '')) + '"></span>'
    + '<strong>' + esc(s.name) + '</strong>'
    + (!local && s.online && s.via ? '<span class="badge acc">' + esc(SRV_PATH[s.via] || s.via) + '</span>' : '')
    + '<span class="spacer"></span><span class="' + st.cls + '">' + esc(st.text) + '</span></div>'
    + '<div class="srvchips">' + srvChips(s.info) + '</div>' + srvStats(s.info, s)
    + acts + '</div>';
}

function renderSrvBox(){
  const el = $('#srvList');
  if(el) el.innerHTML = srvList.map(srvRowHTML).join('');
}

function renderSrvSwitch(){
  const wrap = $('#srvSelWrap'), sel = $('#srvSel');
  if(!wrap || !sel) return;
  wrap.hidden = srvList.length <= 1;
  sel.innerHTML = srvList.map(s => '<option value="' + esc(s.id) + '"' + (s.id === srvCur ? ' selected' : '') + '>'
    + esc(s.name) + (s.online ? '' : '（离线）') + '</option>').join('');
  sel.value = srvCur;
  if(typeof dselSync === 'function') dselSync(sel);
}

async function loadServers(){
  let d;
  try{ d = await api('/api/servers'); }catch(e){ return; }
  if(!d || !Array.isArray(d.servers)) return;
  srvList = d.servers;
  // 选中的 VPS 已被删掉：回到本机
  if(!srvList.some(s => s.id === srvCur)) srvSwitch('local');
  renderSrvSwitch();
  renderSrvBox();
}

function srvSwitch(id){
  if(id === srvCur) return;
  srvCur = id || 'local';
  try{ localStorage.setItem('fanout-server', srvCur); }catch(e){}
  // 切走那一刻在路上的请求全部作废（晚回来的响应不能盖到新 VPS 的界面上）
  srvGen++;
  renderSrvSwitch();
  renderSrvBox();
  // 和 VPS 绑定的缓存一律清掉：上一台的入站 / 证书 / 用户 / 系统信息不能留在
  // 界面上，也不能被「添加用户 / 添加入站」拿去用。以前这里只重画顶栏，
  // 不重读数据，所以切完还得手动刷新整页才对（用户报的那个问题）。
  if(typeof srvDropCaches === 'function') srvDropCaches();
  if(typeof poll === 'function') poll();
  srvPrefetch();
  if(typeof loadPane === 'function' && typeof curTab !== 'undefined') loadPane(curTab);
}

// 当前标签页管不到的 per-VPS 缓存先读一份：节点列表是「添加用户」和
// 「添加入站」表单的来源，不管停在哪一页切过去都要立刻换成新 VPS 的。
function srvPrefetch(){
  const tab = (typeof curTab !== 'undefined') ? curTab : '';
  if(tab === 'nodes') return; // loadPane 会读节点 + WARP
  if(typeof loadNodes === 'function') loadNodes(true);
}

function openSrvBox(){
  renderSrvBox();
  openModal('srvbox');
  loadServers();
}

// 添加 VPS / 更新连接串共用一个弹窗：srvAddFor 为空是添加，否则是给那台换连接串。
var srvAddFor = '';
var srvPending = false;

function openSrvAdd(id){
  srvAddFor = id || '';
  $('#srvAddTitle').textContent = srvAddFor ? '更新连接串 · ' + srvName(srvAddFor) : '添加 VPS';
  $('#srvConn').value = '';
  $('#srvName').value = srvAddFor ? srvName(srvAddFor) : '';
  $('#srvAddCmdWrap').hidden = !!srvAddFor;
  $('#srvAdd').disabled = srvPending;
  const tabs = $('#srvModeTabs');
  if(tabs) tabs.hidden = !!srvAddFor;
  srvAddMode(srvAddFor ? 'direct' : 'rev');
  openModal('srvadd');
}

// 添加 VPS：反向（面板生成一行命令，子机执行即连上）/ 直连（贴连接串）
var srvMode = 'rev';
function srvAddMode(m){
  srvMode = m;
  const rp = $('#srvRevPane'), dp = $('#srvDirectPane');
  if(rp) rp.hidden = m !== 'rev';
  if(dp) dp.hidden = m !== 'direct';
  if($('#srvModeRev')) $('#srvModeRev').classList.toggle('on', m === 'rev');
  if($('#srvModeDirect')) $('#srvModeDirect').classList.toggle('on', m === 'direct');
  if($('#srvAdd')) $('#srvAdd').hidden = m !== 'direct';
  if(m === 'rev'){
    if($('#srvRevCmdWrap')) $('#srvRevCmdWrap').hidden = true;
    if($('#srvRevGen')) $('#srvRevGen').textContent = '生成命令';
    srvLoadUrls('#srvRevUrls', 'srvRevUrl');
  }
}

function srvUrlRows(urls, name){
  return urls.map(u => '<label class="chk"><input type="checkbox" name="' + name + '" value="' + esc(u) + '" checked> ' + esc(u) + '</label>').join('')
    || '<div class="dim">无</div>';
}

async function srvLoadUrls(sel, name){
  const el = $(sel);
  if(!el) return;
  let d;
  try{ d = await postJSON('/api/servers/join/urls', {origin: (typeof location !== 'undefined' && location.origin) || ''}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  if(d.error) return toast(d.error, true);
  el.innerHTML = srvUrlRows(d.urls || [], name);
}

function srvAddUrl(inputSel, listSel, name){
  const inp = $(inputSel), list = $(listSel);
  const v = ((inp && inp.value) || '').trim();
  if(!v || !list) return;
  if(!/^https?:\/\/[^\s'"<>]+$/i.test(v) && !/^[a-z0-9.\-\[\]:]+$/i.test(v)) return toast('地址无效', true);
  const html = list.innerHTML.includes('class="dim"') ? '' : list.innerHTML;
  list.innerHTML = html + srvUrlRows([v], name);
  inp.value = '';
}

function srvPickedUrls(name){
  return Array.from(document.querySelectorAll('input[name="' + name + '"]')).filter(c => c.checked).map(c => c.value);
}

async function srvRevGen(btn){
  const urls = srvPickedUrls('srvRevUrl');
  if(!urls.length) return toast('至少选一个地址', true);
  const d = await withBusy(btn, () => postJSON('/api/servers/join', {urls}, 'local'));
  if(d.error) return toast(d.error, true);
  $('#srvRevCmd').textContent = d.cmd;
  const t = new Date((d.expires || 0) * 1000);
  $('#srvRevExp').textContent = '有效至 ' + String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0') + ' · 一次 · 命令别外发';
  $('#srvRevCmdWrap').hidden = false;
  if(btn) setTimeout(() => { if(btn.isConnected !== false) btn.textContent = '重新生成'; }, 0);
}

// 连接方式（v1.7.23）：直连 ⇄ 反向 两个方向都能切。
// 反向：经现有连接把主面板地址推给子机（老子机给一条加入命令，执行后升级并反向连上）；
// 直连：地址 / 端口留空自动（反向来源 IP + 子机端口），子机放行端口、主面板实测通了才切。
var srvRevID = '', srvRevTab = 'rev';
function srvCurMode(s){ return s.rev ? 'rev' : 'direct'; }

function srvRevView(m){
  srvRevTab = m === 'direct' ? 'direct' : 'rev';
  const s = srvList.find(x => x.id === srvRevID) || {};
  if($('#srRevPane')) $('#srRevPane').hidden = srvRevTab !== 'rev';
  if($('#srDirectPane')) $('#srDirectPane').hidden = srvRevTab !== 'direct';
  if($('#srTabRev')) $('#srTabRev').classList.toggle('on', srvRevTab === 'rev');
  if($('#srTabDirect')) $('#srTabDirect').classList.toggle('on', srvRevTab === 'direct');
  const go = $('#srGo');
  if(go){
    const cur = srvCurMode(s) === srvRevTab;
    // 只有直连的再点直连：没什么可切的；已是反向的点反向 = 更新地址
    go.disabled = cur && srvRevTab === 'direct' && !s.rev;
    go.textContent = cur ? (srvRevTab === 'rev' ? '更新' : '当前') : (srvRevTab === 'rev' ? '切到反向' : '切到直连');
  }
}

function openSrvRev(id){
  srvRevID = id;
  const s = srvList.find(x => x.id === id) || {};
  $('#srTitle').textContent = '连接方式 · ' + (s.name || '');
  $('#srUrls').innerHTML = '';
  if($('#srCmdWrap')) $('#srCmdWrap').hidden = true;
  if($('#srHost')) $('#srHost').value = s.host || '';
  if($('#srPort')) $('#srPort').value = s.port ? String(s.port) : '';
  // 默认停在「另一种」：打开就是为了切换
  srvRevView(srvCurMode(s) === 'rev' ? 'direct' : 'rev');
  openModal('srvrev');
  srvLoadUrls('#srUrls', 'srvRevSet');
}

async function srvRevGo(btn){
  if(srvRevTab === 'direct') return srvDirectOn(btn);
  return srvRevOn(btn);
}

async function srvRevOn(btn){
  const urls = srvPickedUrls('srvRevSet');
  if(!urls.length) return toast('至少选一个地址', true);
  const d = await withBusy(btn, () => postJSON('/api/servers/rev', {id: srvRevID, urls}, 'local'));
  if(d.error) return toast(d.error, true);
  if(d.cmd){
    // 子机版本旧：给命令，子机执行后升级并以同一身份反向连上
    $('#srCmd').textContent = d.cmd;
    const t = new Date((d.expires || 0) * 1000);
    $('#srCmdExp').textContent = '有效至 ' + String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0') + ' · 一次 · 命令别外发';
    $('#srCmdWrap').hidden = false;
    return toast('子机版本旧，在子机执行命令', true);
  }
  closeModal('srvrev');
  toast(d.connected ? '反向已连接' : '已切换，等待连接', !d.connected);
  loadServers();
}

async function srvDirectOn(btn){
  const host = (($('#srHost') || {}).value || '').trim();
  const ps = (($('#srPort') || {}).value || '').trim();
  const port = ps ? Number(ps) : 0;
  if(ps && !(port >= 1 && port <= 65535)) return toast('端口无效', true);
  const d = await withBusy(btn, () => postJSON('/api/servers/rev', {id: srvRevID, off: true, host, port}, 'local'));
  if(d.error) return toast(d.error, true);
  closeModal('srvrev');
  toast('已切到直连');
  loadServers();
}

async function srvAdd(){
  if(srvPending) return;
  const conn = ($('#srvConn').value || '').trim();
  const name = ($('#srvName').value || '').trim();
  if(!conn) return toast('填连接串', true);
  const btn = $('#srvAdd');
  srvPending = true;
  btn.disabled = true;
  let d;
  try{
    d = srvAddFor
      ? await postJSON('/api/servers/repair', {id: srvAddFor, conn, name}, 'local')
      : await postJSON('/api/servers/add', {conn, name}, 'local');
  }catch(e){ d = {error: '请求失败'}; }
  srvPending = false;
  btn.disabled = false;
  if(d.error) return toast(d.error, true);
  $('#srvConn').value = ''; $('#srvName').value = '';
  closeModal('srvadd');
  toast((d.updated ? '已更新 ' : '已添加 ') + (d.name || ''));
  await loadServers();
}

var srvEditID = '';

function openSrvEdit(id){
  const s = srvList.find(x => x.id === id);
  if(!s) return;
  srvEditID = id;
  $('#srvEditTitle').textContent = '修改 · ' + s.name;
  $('#seName').value = s.name || '';
  $('#seHost').value = s.host || '';
  $('#sePort').value = s.port ? String(s.port) : '';
  const local = id === 'local';
  $('#seName').disabled = local; $('#seHost').disabled = local; $('#sePort').disabled = local;
  if($('#seRepair')) $('#seRepair').hidden = local;
  if($('#seRev')) $('#seRev').hidden = local;
  const g = (s.info && s.info.cpu_guard) || null;
  $('#seAlertOn').checked = g ? !!g.alert_on : true;
  $('#seAlertPct').value = g && g.alert_pct ? String(g.alert_pct) : '70';
  $('#seQuotaOn').checked = g ? !!g.quota_on : false;
  $('#seQuotaPct').value = g && g.quota_pct ? String(g.quota_pct) : '75';
  $('#seCPUError').textContent = '';
  $('#seQuotaState').textContent = !g
    ? '这台还没上报 CPU 保护状态（老版本 agent 先升级）；保存会下发设置，失败会报错。'
    : ('当前实际配额：' + (g.quota_actual ? '占整机 ' + g.quota_actual + '%' + (g.cores ? '（' + g.cores + ' 核）' : '') : '不限')
      + (g.quota_error ? '；⚠ ' + g.quota_error : ''));
  openModal('srvedit');
}

async function srvEditSave(){
  const btn = $('#seSave');
  if(btn.disabled) return;
  const name = ($('#seName').value || '').trim(), host = ($('#seHost').value || '').trim();
  const port = Number($('#sePort').value) || 0;
  const cur = srvList.find(x => x.id === srvEditID) || {};
  const local = srvEditID === 'local';
  if(!local && !name) return toast('名称要填', true);
  if(!local && !(cur.rev && !host && !port) && (!host || !port)) return toast('名称、地址、端口都要填', true);
  const cpu_guard = {
    alert_on: $('#seAlertOn').checked,
    alert_pct: Number($('#seAlertPct').value) || 0,
    quota_on: $('#seQuotaOn').checked,
    quota_pct: Number($('#seQuotaPct').value) || 0,
  };
  if(cpu_guard.alert_pct < 1 || cpu_guard.alert_pct > 100) return toast('提醒线要在 1-100% 之间', true);
  if(cpu_guard.quota_pct < 25 || cpu_guard.quota_pct > 100) return toast('CPU 配额要在 25-100% 之间（下限 25% 防把面板卡死）', true);
  btn.disabled = true;
  let d;
  // 设置没变就不下发：老 agent/离线子机也能改名改地址
  const g0 = (cur.info && cur.info.cpu_guard) || {alert_on: true, alert_pct: 70, quota_on: false, quota_pct: 75};
  const guardChanged = cpu_guard.alert_on !== !!g0.alert_on || cpu_guard.alert_pct !== g0.alert_pct
    || cpu_guard.quota_on !== !!g0.quota_on || cpu_guard.quota_pct !== g0.quota_pct;
  const payload = {id: srvEditID, name, host, port};
  if(guardChanged) payload.cpu_guard = cpu_guard;
  try{ d = await postJSON('/api/servers/edit', payload, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  btn.disabled = false;
  if(d.error){ // 配额应用失败留在弹窗报错，不假装保存成功
    $('#seCPUError').textContent = d.error;
    return toast(d.error, true);
  }
  closeModal('srvedit');
  toast('已保存');
  loadServers();
}

async function srvRename(id){
  const v = await promptBox('新名称', srvName(id));
  if(v === null || !String(v).trim()) return;
  const d = await postJSON('/api/servers/rename', {id, name: String(v).trim()}, 'local');
  if(d.error) return toast(d.error, true);
  toast('已改名');
  loadServers();
}

async function srvTest(id){
  const d = await postJSON('/api/servers/test', {id}, 'local');
  if(d.error && d.online === undefined) return toast(d.error, true);
  toast(d.online ? '在线' : (d.panel_down ? '面板未运行' : ('离线：' + (d.error || ''))), !d.online);
  loadServers();
}

async function srvDelete(id){
  if(!(await confirmBox('删除 ' + srvName(id) + '？重新加入是新身份，跨 VPS 入站选择不恢复，要重新勾选。'))) return;
  const d = await postJSON('/api/servers/delete', {id}, 'local');
  if(d.error) return toast(d.error, true);
  if(d.unpair_delivered === false) toast('已删除，子机未收到解除配对，它上线后还会敲门，需在子机上 reset', true);
  else toast('已删除');
  if(srvCur === id) srvSwitch('local');
  loadServers();
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  let b;
  if((b = t.closest('[data-usagedetail]'))) openUsageDetail(b.dataset.srv, b.dataset.usagedetail);
  else if((b = t.closest('[data-srvedit]'))) openSrvEdit(b.dataset.srvedit);
  else if((b = t.closest('[data-srvren]'))) srvRename(b.dataset.srvren);
  else if((b = t.closest('[data-srvtest]'))) srvTest(b.dataset.srvtest);
  else if((b = t.closest('[data-srvdel]'))) srvDelete(b.dataset.srvdel);
  else if((b = t.closest('[data-term]'))) openTermAuth(b.dataset.term); // 不先关 VPS 弹窗：终端直接盖上来，关掉后回到原处
  else if((b = t.closest('[data-termlocal]'))) srvTermLocal(b.dataset.termlocal === '1');
  else if((b = t.closest('[data-copy-id]'))) srvCopy(b.dataset.copyId);
});

function srvCopy(id){
  const el = $('#' + id);
  const v = el ? (el.textContent || el.value || '') : '';
  try{ navigator.clipboard.writeText(v); toast('已复制'); }catch(e){ toast('复制失败', true); }
}

async function srvTermLocal(on){
  if(!on || await confirmBox('开启本机网页终端？')){
    const d = await postJSON('/api/term/local', {on}, 'local');
    if(d.error) return toast(d.error, true);
    toast(on ? '终端已开启' : '终端已关闭');
    loadServers();
  }
}

// ---- 添加入站：多选 VPS ----

function ncSrvRender(){
  const wrap = $('#ncSrvWrap'), list = $('#ncSrvList'), res = $('#ncResult');
  if(res){ res.hidden = true; res.innerHTML = ''; }
  if(!wrap || !list) return;
  wrap.hidden = srvList.length <= 1;
  list.innerHTML = '<label class="chk"><input type="checkbox" id="ncSrvAll"> 全部</label>'
    + srvList.map(s => '<label class="chk"><input type="checkbox" name="ncSrv" value="' + esc(s.id) + '"'
      + (s.id === srvCur ? ' checked' : '') + '> ' + esc(s.name) + (s.online ? '' : '（离线）') + '</label>').join('');
  const all = document.getElementById('ncSrvAll');
  if(all) all.onchange = () => {
    document.querySelectorAll('input[name="ncSrv"]').forEach(c => { c.checked = all.checked; });
  };
}

// 选中的 VPS id；没有多选框（只有本机）时就是当前 VPS。
function ncSrvPicked(){
  const boxes = Array.from(document.querySelectorAll('input[name="ncSrv"]'));
  const wrap = $('#ncSrvWrap');
  if(!boxes.length || (wrap && wrap.hidden)) return [srvCur];
  return boxes.filter(c => c.checked).map(c => c.value);
}

// 证书域名是按当前 VPS 的证书列表选的：别的 VPS 上没有同名证书就不发，直接报缺哪张（不借用本机的证书 / 域名）。
async function ncCertMissing(id, domain){
  if(!domain || id === srvCur) return '';
  let d;
  try{
    const r = await fetch('api/nodes', srvOpts({}, id));
    d = await r.json();
  }catch(e){ return ''; }
  if(!d || d.error || !Array.isArray(d.cert_domains)) return '';
  return d.cert_domains.includes(domain) ? '' : '缺少 ' + domain + ' 的证书';
}

// 同一个创建请求并发发给每台，互不影响。
async function createOnServers(body, ids){
  return Promise.all(ids.map(async id => {
    const miss = await ncCertMissing(id, body && body.domain);
    if(miss) return {id, name: srvName(id), ok: false, error: miss};
    let d;
    try{ d = await postJSON('/api/nodes/create', body, id); }
    catch(e){ d = {error: '离线'}; }
    return d && !d.error
      ? {id, name: srvName(id), ok: true, tag: (d.node && d.node.tag) || ''}
      : {id, name: srvName(id), ok: false, error: (d && d.error) || '失败'};
  }));
}

function ncResultHTML(res){
  return res.map(r => '<div class="srvresrow"><strong>' + esc(r.name) + '</strong> '
    + (r.ok ? '<span class="ok">成功</span> ' + esc(r.tag) : '<span class="bad">失败：' + esc(r.error) + '</span>')
    + '</div>').join('');
}

function initServers(){
  const b = $('#srvBtn');
  // v1.7.21：点「VPS」先过 12 小时安全验证，验完自动打开（已验过就直接开）
  if(b) b.onclick = async () => {
    if(await requireUnlock()) openSrvBox();
  };
  const open = $('#srvAddOpen');
  if(open) open.onclick = () => openSrvAdd('');
  const add = $('#srvAdd');
  if(add) add.onclick = srvAdd;
  const usageRetry = $('#srvUsageRetry');
  if(usageRetry) usageRetry.onclick = () => openUsageDetail(srvUsageID, srvUsageKind);
  const save = $('#seSave');
  if(save) save.onclick = srvEditSave;
  const rp = $('#seRepair');
  if(rp) rp.onclick = () => { closeModal('srvedit'); openSrvAdd(srvEditID); };
  const sr = $('#seRev');
  if(sr) sr.onclick = () => { closeModal('srvedit'); openSrvRev(srvEditID); };
  if($('#srvModeRev')) $('#srvModeRev').onclick = () => srvAddMode('rev');
  if($('#srvModeDirect')) $('#srvModeDirect').onclick = () => srvAddMode('direct');
  if($('#srvRevAdd')) $('#srvRevAdd').onclick = () => srvAddUrl('#srvRevCustom', '#srvRevUrls', 'srvRevUrl');
  if($('#srvRevGen')) $('#srvRevGen').onclick = e => srvRevGen(e.currentTarget);
  if($('#srAdd')) $('#srAdd').onclick = () => srvAddUrl('#srCustom', '#srUrls', 'srvRevSet');
  if($('#srGo')) $('#srGo').onclick = e => srvRevGo(e.currentTarget);
  if($('#srTabRev')) $('#srTabRev').onclick = () => srvRevView('rev');
  if($('#srTabDirect')) $('#srTabDirect').onclick = () => srvRevView('direct');
  const sel = $('#srvSel');
  if(sel) sel.onchange = () => srvSwitch(sel.value);
  renderSrvSwitch();
  loadServers();
  setInterval(() => { if(!document.hidden) loadServers(); }, 10000);
  document.addEventListener('visibilitychange', () => { if(!document.hidden) loadServers(); });
}
