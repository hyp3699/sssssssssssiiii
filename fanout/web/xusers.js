/* 跨 VPS 订阅用户：添加 / 编辑表单按 VPS 分组列入站，用户卡片显示各台状态与合计流量。
   只在主面板、当前选本机且有子机时出现；只勾本机入站的新用户仍走原来的单机接口。
   依赖 app.js 的 $ / api / esc / toast / copy / fmtBytes / srvCur / openModal / closeModal，
   servers.js 的 srvList / srvName，admin.js 的 postJSON / confirmBox / promptBox / tag / loadSubs / loadNodes。 */

var xState = {users: [], servers: []};
var xForm = {on: false, edit: ''};

// 有子机且当前在本机：用户管理按多 VPS 方式工作
function xMulti(){
  return srvCur === 'local' && Array.isArray(srvList) && srvList.length > 1;
}

async function loadXUsers(){
  const gen = srvGen;
  if(srvCur !== 'local'){ xState.users = []; return; }
  try{
    const d = await api('/api/xusers');
    if(srvStale(gen) || srvCur !== 'local') return;
    if(d && Array.isArray(d.users)) xState.users = d.users;
  }catch(e){ xState.users = []; }
}

function xServerChip(s){
  let cls = s.online ? '' : 'bad', note = '';
  if(s.pending){ cls = 'warn'; note = ' 待同步'; }
  else if(s.stale){ cls = 'warn'; note = ' 缓存'; }
  else if(!s.online){ note = ' 离线'; }
  return '<span class="badge ' + cls + '"' + (s.error ? ' title="' + esc(s.error) + '"' : '') + '>'
    + esc(s.name) + ' · ' + (s.files || []).length + note + '</span>';
}

function xUserCardHTML(u){
  const traf = u.limit_bytes
    ? ('已用 ' + fmtBytes(u.used) + ' / ' + fmtBytes(u.limit_bytes))
    : ('已用 ' + fmtBytes(u.used) + ' · 无限制');
  return '<div class="card" data-xuser="' + esc(u.name) + '">'
    + '<div class="top"><span class="name">' + esc(u.name) + '</span>' + tag('acc', '多 VPS')
    + (u.disabled ? tag('bad', '已停用') : '') + '</div>'
    + '<div class="sub">' + esc(traf) + (u.period === 'day' ? ' · 每日清零' : u.period === 'month' ? ' · 每月清零' : '') + ' · ' + (u.links || []).length + ' 条节点</div>'
    + '<div class="top" style="margin-top:6px;gap:5px;flex-wrap:wrap">' + (u.servers || []).map(xServerChip).join('') + '</div>'
    + '<div class="sub mono">' + esc(u.sub_url || '（订阅地址未生成）') + '</div>'
    + (u.sub_json_url ? '<div class="sub mono">JSON：' + esc(u.sub_json_url) + '</div>' : '')
    + '<div class="acts" style="flex-wrap:wrap"><button data-xact="copy">复制订阅</button>'
    + (u.sub_json_url ? '<button data-xact="copyjson">复制 JSON 订阅</button>' : '')
    + '<button data-xact="links">节点</button>'
    + '<button data-xact="edit">编辑</button>'
    + '<button data-xact="limit">限额</button>'
    + '<button data-xact="autojoin">新节点自动加入：' + (u.auto_join ? '开' : '关') + '</button>'
    + (u.used || u.disabled ? '<button data-xact="reset">重置流量</button>' : '')
    + '<button class="danger" data-xact="delete">删除</button></div></div>';
}

function xUsersHTML(){
  return (xState.users || []).map(xUserCardHTML).join('');
}

// ---- 表单 ----

// servers: [{id, name, online, nodes:[{file, tag, port}], error}]；picked: {"id|file": true}
function xNodesHTML(servers, picked){
  return (servers || []).map(s => {
    const head = '<div class="xgrp"><strong>' + esc(s.name) + '</strong>'
      + (!s.online ? ' <span class="dim">离线</span>' : s.error ? ' <span class="bad">' + esc(s.error) + '</span>' : '') + '</div>';
    const nodes = (s.nodes || []).map(n => {
      const v = s.id + '|' + n.file;
      return '<label><input type="checkbox" value="' + esc(v) + '"' + (picked[v] ? ' checked' : '') + '> '
        + esc(n.tag) + ' <span class="dim">:' + esc(n.port) + '</span></label>';
    }).join('');
    // 离线 VPS 上已选的入站保留（不显示就会在保存时被摘掉）
    const kept = Object.keys(picked).filter(k => k.startsWith(s.id + '|') && !(s.nodes || []).some(n => s.id + '|' + n.file === k))
      .map(k => '<label><input type="checkbox" value="' + esc(k) + '" checked> ' + esc(k.slice(s.id.length + 1)) + ' <span class="dim">缓存</span></label>').join('');
    return head + (nodes + kept || '<div class="dim">无入站</div>');
  }).join('');
}

function xPickedNodes(){
  return Array.from(document.querySelectorAll('#saFiles input:checked')).map(i => {
    const p = String(i.value).indexOf('|');
    return p < 0 ? {server: 'local', file: i.value} : {server: i.value.slice(0, p), file: i.value.slice(p + 1)};
  });
}

async function xOpenForm(edit){
  xForm = {on: true, edit: edit || ''};
  const u = edit ? (xState.users || []).find(x => x.name === edit) : null;
  $('#saTitle').textContent = edit ? '编辑 ' + edit : '添加用户';
  $('#saName').value = edit || '';
  $('#saName').disabled = !!edit;
  $('#saUUID').value = '';
  $('#saUUIDRow').hidden = !!edit;
  $('#saFiles').innerHTML = '<div class="dim">读取中…</div>';
  const go = $('#saGo'); go.disabled = true; go.textContent = edit ? '保存' : '创建';
  $('#saSite').hidden = true;
  openModal('subadd');
  let d = {};
  try{ d = await api('/api/xusers?nodes=1'); }catch(e){ d = {error: '读取失败'}; }
  if(d.error){ $('#saFiles').innerHTML = '<div class="bad">' + esc(d.error) + '</div>'; return; }
  const picked = {};
  ((u && u.nodes) || []).forEach(n => { picked[n.server + '|' + n.file] = true; });
  $('#saFiles').innerHTML = xNodesHTML(d.servers || [], picked);
  go.disabled = false;
  if(!edit && d.sub_ready === false && typeof openSubAddSite === 'function') await openSubAddSite();
}

function xResultsText(res){
  const bad = (res || []).filter(r => !r.ok);
  return bad.length ? ('待同步：' + bad.map(r => r.name).join('、')) : '';
}

async function xSubmit(){
  const go = $('#saGo');
  if(go.disabled) return;
  const nodes = xPickedNodes();
  if(!nodes.length) return toast('至少选一个入站', true);
  const edit = xForm.edit;
  // 新用户只勾了本机：按原来的单机用户建
  if(!edit && nodes.every(n => n.server === 'local')){
    xForm.on = false;
    return submitSubAdd(nodes.map(n => n.file));
  }
  const body = {name: edit || $('#saName').value.trim(), uuid: edit ? '' : $('#saUUID').value.trim(), nodes, edit: !!edit};
  if(!edit && !$('#saSite').hidden){
    if(!$('#saCert').value) return toast('先申请证书', true);
    body.sub_cert = $('#saCert').value;
    body.sub_prefix = $('#saPrefixRow').hidden ? '' : $('#saPrefix').value.trim();
    body.sub_port = Number($('#saPort').value);
  }
  go.disabled = true; go.textContent = edit ? '保存中…' : '创建中…';
  let d;
  try{ d = await postJSON('/api/xusers/save', body, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  go.disabled = false; go.textContent = edit ? '保存' : '创建';
  if(d.error) return toast(d.error, true);
  xForm.on = false;
  closeModal('subadd');
  const warn = xResultsText(d.results);
  toast((edit ? '已保存' : '已创建 ' + ((d.user && d.user.name) || '')) + (warn ? '，' + warn : ''), !!warn);
  loadSubs();
  if(typeof loadNodes === 'function') loadNodes(true);
}

async function xAction(name, act){
  const u = (xState.users || []).find(x => x.name === name);
  if(!u) return;
  if(act === 'copy'){
    if(!u.sub_url) return toast('没有订阅地址', true);
    return copy(u.sub_url);
  }
  if(act === 'copyjson'){
    if(!u.sub_json_url) return toast('没有 JSON 订阅', true);
    return copy(u.sub_json_url);
  }
  if(act === 'links'){
    $('#logtitle').textContent = '节点 · ' + name;
    $('#logtext').value = (u.links || []).join('\n');
    $('#logcopy').onclick = () => copy($('#logtext').value);
    return openModal('logbox');
  }
  if(act === 'edit') return xOpenForm(name);
  if(act === 'autojoin'){
    const d = await postJSON('/api/xusers/autojoin', {name, on: !u.auto_join}, 'local');
    if(d && d.error) return toast(d.error, true);
    toast('新节点自动加入已' + (d.auto_join ? '开启' : '关闭'));
    return loadSubs();
  }
  let d;
  if(act === 'limit'){
    const v = await promptBox('总流量 GB（0 不限）', u.limit_bytes ? String(Math.round(u.limit_bytes / 1073741824 * 100) / 100) : '0');
    if(v === null) return;
    const pv = await promptBox('清零周期：0 不清零，1 每日，2 每月', u.period === 'day' ? '1' : u.period === 'month' ? '2' : '0');
    if(pv === null) return;
    const period = String(pv).trim() === '1' ? 'day' : String(pv).trim() === '2' ? 'month' : 'none';
    d = await postJSON('/api/xusers/limit', {name, limit: String(v).trim(), period}, 'local');
  }else if(act === 'reset'){
    if(!(await confirmBox('重置 ' + name + ' 的流量？'))) return;
    d = await postJSON('/api/xusers/reset', {name}, 'local');
  }else if(act === 'delete'){
    if(!(await confirmBox('删除用户 ' + name + '？所有 VPS 上都会删除。'))) return;
    d = await postJSON('/api/xusers/delete', {name}, 'local');
  }else return;
  if(!d || d.error) return toast((d && d.error) || '失败', true);
  const warn = xResultsText(d.results);
  toast(({limit: '已设置', reset: '已重置', delete: '已删除'})[act] + (warn ? '，' + warn : ''), !!warn);
  loadSubs();
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t) return;
  const b = t.closest('[data-xact]');
  if(!b) return;
  const card = b.closest('[data-xuser]');
  if(card) xAction(card.dataset.xuser, b.dataset.xact);
});
