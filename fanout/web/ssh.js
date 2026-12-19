/* SSH 客户端（v1.7.22）：VPS 弹窗底部「SSH」→ 已保存的 SSH 机器列表 → 全屏 xterm 里连。
   可以同时连着多台（各是一条 SSH 会话、一张终端标签），列表上标「已连接」，点「切回」直接切过去。
   密码与私钥都在主面板服务端 AES-256-GCM 加密保存，这里只拿得到 has_pass / has_key 状态。
   依赖 app.js 的 $ / api / esc / toast / openModal / closeModal,
   admin.js 的 postJSON / confirmBox, servers.js 的 openSrvBox,
   unlock.js 的 requireUnlock / unlockReset, term.js 的 openTerm。 */

var sshHosts = [], sshKeys = [], sshEditID = '', sshAuthMode = 'password', sshPending = false;

function sshHostByID(id){ return sshHosts.find(x => x.id === id) || null; }

function sshAuthText(h){
  if(h.auth === 'key'){
    if(h.key_name) return '私钥 · ' + h.key_name;
    return h.has_key ? '私钥' : '私钥（缺失）';
  }
  return h.has_pass ? '密码' : '密码（缺失）';
}

function sshFPText(h){
  if(!h.host_fp) return '<span class="badge warn">首次连接记录指纹</span>';
  const fp = String(h.host_fp).replace(/^SHA256:/, '');
  return '<span class="badge ok" title="' + esc(h.host_fp) + '">指纹 OK ' + esc(fp.slice(0, 10)) + '</span>';
}

function sshAddrText(h){ return h.user + '@' + h.host + ':' + h.port; }

// 这台机器已经开着 SSH 标签？（可以同时连多台，列表上标「已连接」给「切回」）
function sshOnline(id){
  return typeof termOnline === 'function' ? termOnline('ssh', id) : null;
}

function sshRowHTML(h){
  const on = sshOnline(h.id);
  return '<div class="card sshrow">'
    + '<div class="srvtop"><span class="dot' + (h.host_fp ? ' up' : ' warn') + '"></span>'
    + '<strong>' + esc(h.name) + '</strong>'
    + '<span class="badge acc">' + esc(sshAuthText(h)) + '</span>'
    + (on ? '<span class="badge ok">已连接</span>' : '')
    + '<span class="spacer"></span>' + sshFPText(h) + '</div>'
    + '<div class="addr">' + esc(sshAddrText(h)) + '</div>'
    + '<div class="acts">'
    + (on ? '<button class="primary" data-sshgo="' + esc(h.id) + '">切回</button>'
          + '<button data-sshconn="' + esc(h.id) + '">再连一个</button>'
        : '<button class="primary" data-sshconn="' + esc(h.id) + '">连接</button>')
    + '<button data-sshedit="' + esc(h.id) + '">编辑</button>'
    + (h.host_fp ? '<button data-sshfp="' + esc(h.id) + '">重置指纹</button>' : '')
    + '<button class="danger" data-sshdel="' + esc(h.id) + '">删除</button>'
    + '</div></div>';
}

function renderSSHBox(){
  // v1.7.23：SSH 页也能直接开面板管理的 VPS 终端（与「新终端」选择器同一套）
  const vps = $('#sshVps');
  if(vps && typeof termPickVpsHTML === 'function') vps.innerHTML = termPickVpsHTML();
  const list = $('#sshList');
  if(list) list.innerHTML = sshHosts.map(sshRowHTML).join('');
  const cnt = $('#sshCount');
  if(cnt) cnt.textContent = sshHosts.length ? sshHosts.length + ' 台' : '';
  const empty = $('#sshEmpty');
  if(empty) empty.hidden = sshHosts.length > 0;
}

// 打开 SSH 列表：跟前两个入口一样先过 12 小时安全验证
async function openSSHBox(){
  if(!(await requireUnlock())) return;
  renderSSHBox();
  openModal('sshbox');
  if(typeof loadServers === 'function') loadServers().then(renderSSHBox, () => {});
  await loadSSH();
}

async function loadSSH(){
  let d;
  try{ d = await api('/api/ssh'); }
  catch(e){
    if(/安全验证/.test(String(e && e.message))) { unlockReset(); }
    return;
  }
  if(!d || d.error || !Array.isArray(d.hosts)) return;
  sshHosts = d.hosts;
  sshKeys = Array.isArray(d.keys) ? d.keys : [];
  renderSSHBox();
}

// ---- 添加 / 编辑 ----

function sshKeyOptions(picked){
  const rows = ['<option value="">（粘贴到下面）</option>'];
  (sshKeys || []).forEach(k => {
    const label = k.server + ' · ' + (k.name || k.fp);
    rows.push('<option value="' + esc(k.id) + '"' + (k.id === picked ? ' selected' : '') + '>' + esc(label) + '</option>');
  });
  return rows.join('');
}

function sshAuthView(mode){
  sshAuthMode = mode === 'key' ? 'key' : 'password';
  if($('#sshPwPane')) $('#sshPwPane').hidden = sshAuthMode !== 'password';
  if($('#sshKeyPane')) $('#sshKeyPane').hidden = sshAuthMode !== 'key';
  if($('#sshAuthPw')) $('#sshAuthPw').classList.toggle('on', sshAuthMode === 'password');
  if($('#sshAuthKey')) $('#sshAuthKey').classList.toggle('on', sshAuthMode === 'key');
}

function openSSHEdit(id){
  sshEditID = id || '';
  const h = id ? sshHostByID(id) : null;
  if($('#sshEditTitle')) $('#sshEditTitle').textContent = h ? '修改 · ' + h.name : '添加 SSH 机器';
  if($('#sshName')) $('#sshName').value = h ? h.name : '';
  if($('#sshHost')) $('#sshHost').value = h ? h.host : '';
  if($('#sshPort')) $('#sshPort').value = h ? String(h.port || 22) : '22';
  if($('#sshUser')) $('#sshUser').value = h ? h.user : 'root';
  if($('#sshPass')) $('#sshPass').value = '';
  if($('#sshKeyText')) $('#sshKeyText').value = '';
  if($('#sshKeyPick')) $('#sshKeyPick').innerHTML = sshKeyOptions(h ? h.key_id : '');
  const hint = $('#sshEditHint');
  if(hint){
    const tip = h
      ? '密码 / 私钥留空就是不改。' + (h.auth === 'password' && h.has_pass ? '已保存密码。' : '')
        + (h.auth === 'key' && h.has_key ? '已保存私钥' + (h.key_name ? '（' + h.key_name + '）' : '') + '。' : '')
      : '';
    hint.textContent = tip;
    hint.hidden = !tip;
  }
  sshAuthView(h ? h.auth : 'password');
  openModal('sshedit');
}

async function sshSave(){
  if(sshPending) return;
  const name = (($('#sshName') || {}).value || '').trim();
  const host = (($('#sshHost') || {}).value || '').trim();
  const port = Number((($('#sshPort') || {}).value || '').trim()) || 0;
  const user = (($('#sshUser') || {}).value || '').trim() || 'root';
  if(!host) return toast('填主机地址', true);
  const body = {id: sshEditID, name, host, port, user, auth: sshAuthMode};
  if(sshAuthMode === 'password'){
    body.password = (($('#sshPass') || {}).value || '');
  } else {
    body.key_id = ($('#sshKeyPick') && $('#sshKeyPick').value) || '';
    body.key_text = (($('#sshKeyText') || {}).value || '');
    if(!body.key_id && !body.key_text && !(sshEditID && (sshHostByID(sshEditID) || {}).has_key))
      return toast('选一把面板里的私钥，或粘贴私钥', true);
  }
  const btn = $('#sshSave');
  sshPending = true;
  if(btn) btn.disabled = true;
  let d;
  try{ d = await postJSON('/api/ssh/save', body, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  sshPending = false;
  if(btn) btn.disabled = false;
  if(d && d.need_unlock){
    unlockReset();
    if(await requireUnlock()) return sshSave();
    return;
  }
  if(d && d.error) return toast(d.error, true);
  closeModal('sshedit');
  toast(sshEditID ? '已保存' : '已添加');
  await loadSSH();
}

async function sshDelete(id){
  const h = sshHostByID(id);
  if(!(await confirmBox('删除 ' + ((h && h.name) || '') + '？'))) return;
  const d = await postJSON('/api/ssh/delete', {id}, 'local');
  if(d && d.need_unlock){ unlockReset(); return; }
  if(d && d.error) return toast(d.error, true);
  toast('已删除');
  await loadSSH();
}

async function sshResetFP(id){
  const h = sshHostByID(id);
  if(!(await confirmBox('重置「' + ((h && h.name) || '') + '」的主机指纹？\n重装了系统才这么做：下次连接会重新记下新的指纹。'))) return;
  const d = await postJSON('/api/ssh/resetfp', {id}, 'local');
  if(d && d.need_unlock){ unlockReset(); return; }
  if(d && d.error) return toast(d.error, true);
  toast('已重置，下次连接重新记录');
  await loadSSH();
}

// 连接：先换票据（服务端此时就连上了，错在哪里当场报），再开一个终端标签。
// 不关前面已经连着的会话：可以同时连着多台 VPS，在标签条上一键切。
var sshConnecting = false;
async function sshConnect(id){
  const h = sshHostByID(id);
  if(!h || sshConnecting) return;
  sshConnecting = true;
  toast('连接中…');
  let d;
  try{ d = await postJSON('/api/ssh/ticket', {id}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  sshConnecting = false;
  if(d && d.need_unlock){
    unlockReset();
    if(await requireUnlock()) return sshConnect(id);
    return;
  }
  if(!d || d.error || !d.ticket) return toast((d && d.error) || '连接失败', true);
  loadSSH(); // 首次连接会记下指纹，回来刷新一下状态
  openTerm(d.ticket, d.name || h.name, null, {mode: 'ssh', hostID: id});
}

// 切回已经连着的那台：不重连，直接把它那个标签显出来
function sshGo(id){
  const s = sshOnline(id);
  if(!s) return sshConnect(id);
  termReopen();
  termActivate(s, true);
  closeModal('sshbox');
}

function initSSH(){
  const open = $('#srvSshOpen');
  if(open) open.onclick = () => openSSHBox();
  const add = $('#sshAddOpen');
  if(add) add.onclick = () => openSSHEdit('');
  const save = $('#sshSave');
  if(save) save.onclick = sshSave;
  if($('#sshAuthPw')) $('#sshAuthPw').onclick = () => sshAuthView('password');
  if($('#sshAuthKey')) $('#sshAuthKey').onclick = () => sshAuthView('key');
  if(typeof document !== 'undefined' && document.addEventListener){
    document.addEventListener('click', e => {
      const t = e.target && e.target.closest ? e.target : null;
      if(!t) return;
      let b;
      if((b = t.closest('[data-sshgo]'))) sshGo(b.dataset.sshgo);
      else if((b = t.closest('[data-sshconn]'))) sshConnect(b.dataset.sshconn);
      else if((b = t.closest('[data-sshedit]'))) openSSHEdit(b.dataset.sshedit);
      else if((b = t.closest('[data-sshdel]'))) sshDelete(b.dataset.sshdel);
      else if((b = t.closest('[data-sshfp]'))) sshResetFP(b.dataset.sshfp);
    });
  }
}
