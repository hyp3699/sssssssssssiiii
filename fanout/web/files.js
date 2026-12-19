/* 文件管理（v1.7.17）：终端标题栏「文件」打开，管当前终端那台 VPS 的文件。
   请求一律发给主面板 /api/term/files/<op>?server=<id>（子机由主面板转发）。
   v1.7.22：SSH 标签走 /api/ssh/files/<op>?ssh=<会话令牌>（面板经那条 SSH 连接的 SFTP 子系统）。
   依赖 app.js 的 $ / esc / toast / openModal / closeModal / fmtBytes，
   admin.js 的 postJSON / confirmBox / promptBox，term.js 的 termSess / termTarget。 */

var fm = {server: 'local', ssh: '', name: '', path: '/root', entries: [], busy: false, edit: null, lastKey: ''};
var FM_UPLOAD_MAX = 100 * 1024 * 1024;
var FM_PAGE = 200;            // 大目录分批渲染，手机上不卡
var FM_BLOB_MAX = 50 * 1024 * 1024; // 这以内的下载先取回再存，能看到出错原因

// 当前标签是 SSH 终端就走远程文件（api/ssh/files，用那条 SSH 会话传），否则走面板 / 子机
function fmURL(op, q){
  const o = fm.ssh ? Object.assign({ssh: fm.ssh}, q || {}) : Object.assign({server: fm.server}, q || {});
  return (fm.ssh ? 'api/ssh/files/' : 'api/term/files/') + op + '?' + new URLSearchParams(o).toString();
}

// 切标签后回来别把上一台机器的目录带过来
function fmKey(){ return fm.ssh ? 'ssh:' + fm.ssh : 'term:' + fm.server; }

function fmJoin(dir, name){ return (dir === '/' ? '' : dir) + '/' + name; }

function fmTime(t){
  if(!t) return '';
  const d = new Date(t * 1000), z = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes());
}

async function fmGet(op, q){
  let r;
  try{ r = await fetch(fmURL(op, q)); }
  catch(e){ return {error: '网络错误'}; }
  if(r.status === 401){ location.reload(); return {error: '登录已过期'}; }
  const d = await r.json().catch(() => ({}));
  if(!r.ok && !d.error) return {error: 'HTTP ' + r.status};
  return d;
}

function fmPost(op, body){ return postJSON('/' + fmURL(op), body, 'local'); }

function fmOpen(){
  const s = typeof termSess !== 'undefined' ? termSess : null;
  // SSH 标签：会话还没拿到令牌就开文件会落到别的机器上，先等等
  if(s && s.mode === 'ssh' && !s.token) return toast('这台的 SSH 会话还没连上，稍等一下再开', true);
  fm.ssh = (s && s.mode === 'ssh' && s.token) ? s.token : '';
  fm.server = (s && s.server) || (typeof termTarget !== 'undefined' ? termTarget : 'local') || 'local';
  fm.name = (s && s.name) || '';
  $('#fmTitle').textContent = '文件' + (fm.name ? ' · ' + fm.name : '');
  $('#fmList').innerHTML = '';
  fmState('');
  openModal('fmbox');
  const key = fmKey();
  fmLoad(key === fm.lastKey && fm.path ? fm.path : '/root', true);
  fm.lastKey = key;
}

function fmState(t, bad){
  const el = $('#fmState');
  if(!el) return;
  el.textContent = t || '';
  el.className = 'hintline' + (bad ? ' bad' : '');
  el.hidden = !t;
}

// 地址栏手输的路径才去首尾空格；点进来的目录名原样（可能带空格）
function fmGoTyped(){ fmLoad(String($('#fmPath').value || '').trim()); }

async function fmLoad(path, fallback){
  path = String(path || '') || '/';
  if(path[0] !== '/') path = fmJoin(fm.path || '/', path);
  fmState('加载中');
  const d = await fmGet('list', {path});
  if(d.error){
    if(fallback && path !== '/') return fmLoad('/', false);
    fmState(d.error, true);
    return toast(d.error, true);
  }
  fmState('');
  fm.path = d.path;
  fm.entries = d.entries || [];
  $('#fmPath').value = d.path;
  $('#fmUp').disabled = !d.parent;
  fmRender(d.more);
}

function fmIcon(e){
  return e.dir
    ? '<svg viewBox="0 0 24 24"><path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>'
    : '<svg viewBox="0 0 24 24"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/></svg>';
}

function fmRowHTML(e, i){
  const meta = (e.dir ? '' : fmtBytes(e.size) + ' · ') + fmTime(e.mtime) + (e.mode ? ' · ' + e.mode : '') + (e.link ? ' · 链接' : '');
  return '<div class="fmrow">'
    + '<button class="fmname' + (e.dir ? ' dir' : '') + '" data-fmo="' + i + '">' + fmIcon(e) + '<span>' + esc(e.name) + '</span></button>'
    + '<span class="fmmeta">' + esc(meta) + '</span>'
    + '<span class="fmacts">'
    + (e.dir ? '' : '<button data-fmdl="' + i + '">下载</button>')
    + '<button data-fmmv="' + i + '">改名</button>'
    + '<button class="danger" data-fmrm="' + i + '">删除</button>'
    + '</span></div>';
}

// 一批 FM_PAGE 行，后面还有就带「更多」
function fmBatchHTML(from){
  const to = Math.min(fm.entries.length, from + FM_PAGE);
  let h = '';
  for(let i = from; i < to; i++) h += fmRowHTML(fm.entries[i], i);
  fm.shown = to;
  if(to < fm.entries.length) h += '<button class="fmmore" id="fmMore" data-fmmore="1">更多 · ' + (fm.entries.length - to) + '</button>';
  return h;
}

function fmRender(more){
  fm.shown = 0;
  $('#fmList').innerHTML = fm.entries.length ? fmBatchHTML(0) : '<div class="hintline">空</div>';
  if(more) fmState('只列出前 5000 项');
}

function fmMore(){
  const b = $('#fmMore');
  if(b && b.remove) b.remove();
  $('#fmList').insertAdjacentHTML('beforeend', fmBatchHTML(fm.shown || 0));
}

async function fmEnter(i){
  const e = fm.entries[i];
  if(!e) return;
  const p = fmJoin(fm.path, e.name);
  if(e.dir) return fmLoad(p);
  fmEditOpen(p, e.name);
}

async function fmEditOpen(p, name){
  const d = await fmGet('read', {path: p});
  if(d.error) return toast(d.error, true);
  fm.edit = {path: p, orig: d.content};
  $('#fmeTitle').textContent = name || p;
  $('#fmeText').value = d.content;
  openModal('fmedit');
}

async function fmEditSave(){
  const ed = fm.edit;
  if(!ed) return;
  const b = $('#fmeSave');
  const text = $('#fmeText').value;
  await withBusy(b, async () => {
    const d = await fmPost('write', {path: ed.path, content: text});
    if(d.error) return toast(d.error, true);
    ed.orig = text;
    toast('已保存');
    fmLoad(fm.path);
  });
}

async function fmEditClose(){
  const ed = fm.edit;
  if(ed && $('#fmeText').value !== ed.orig && !(await confirmBox('放弃修改？', true))) return;
  fm.edit = null;
  closeModal('fmedit');
}

async function fmNew(dir){
  const n = await promptBox(dir ? '文件夹名' : '文件名', '');
  if(n == null || !String(n).trim()) return;
  const name = String(n);
  if(name.includes('/')) return toast('名字不能带 /', true);
  const d = await fmPost(dir ? 'mkdir' : 'touch', {path: fmJoin(fm.path, name)});
  if(d.error) return toast(d.error, true);
  await fmLoad(fm.path);
  if(!dir) fmEditOpen(fmJoin(fm.path, name), name);
}

async function fmRename(i){
  const e = fm.entries[i];
  if(!e) return;
  const n = await promptBox('新名字', e.name);
  if(n == null) return;
  const name = String(n);
  if(!name.trim() || name === e.name) return;
  const to = name[0] === '/' ? name : fmJoin(fm.path, name);
  const d = await fmPost('rename', {path: fmJoin(fm.path, e.name), to});
  if(d.error) return toast(d.error, true);
  fmLoad(fm.path);
}

async function fmDelete(i){
  const e = fm.entries[i];
  if(!e) return;
  const p = fmJoin(fm.path, e.name);
  if(!(await confirmBox('删除 ' + p + (e.dir && !e.link ? '（含全部内容）' : '') + '？', true))) return;
  const d = await fmPost('delete', {path: p});
  if(d.error) return toast(d.error, true);
  toast('已删除');
  fmLoad(fm.path);
}

function fmSave(href, name){
  const a = document.createElement('a');
  a.href = href;
  a.download = name;
  a.rel = 'noopener';
  document.body.appendChild(a);
  if(a.click) a.click();
  if(a.remove) a.remove();
}

// 先看响应：出错（JSON / 非 200）就提示，不把错误当文件存下来
async function fmDownload(i){
  const e = fm.entries[i];
  if(!e || e.dir) return;
  const url = fmURL('download', {path: fmJoin(fm.path, e.name)});
  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  let r;
  try{ r = await fetch(url, ac ? {signal: ac.signal} : {}); }
  catch(err){ return toast('网络错误', true); }
  if(r.status === 401){ location.reload(); return; }
  const ct = String((r.headers && r.headers.get && r.headers.get('Content-Type')) || '');
  if(!r.ok || /application\/json/i.test(ct)){
    const d = await r.json().catch(() => ({}));
    return toast(d.error || ('HTTP ' + r.status), true);
  }
  if(e.size <= FM_BLOB_MAX && r.blob && typeof URL !== 'undefined' && URL.createObjectURL){
    let blob;
    try{ blob = await r.blob(); }catch(err){ return toast('下载中断', true); }
    const u = URL.createObjectURL(blob);
    fmSave(u, e.name);
    setTimeout(() => URL.revokeObjectURL(u), 60000);
    return;
  }
  if(ac) ac.abort();
  fmSave(url, e.name);
}

async function fmUpload(files){
  files = Array.from(files || []);
  if(!files.length) return;
  const total = files.reduce((n, f) => n + f.size, 0);
  if(total > FM_UPLOAD_MAX) return toast('超过 100MB', true);
  const have = new Set(fm.entries.map(e => e.name));
  const dup = files.filter(f => have.has(f.name)).map(f => f.name);
  let overwrite = false;
  if(dup.length){
    if(!(await confirmBox('覆盖 ' + dup.join('、') + '？', true))) return;
    overwrite = true;
  }
  const fd = new FormData();
  files.forEach(f => fd.append('file', f, f.name));
  const dir = fm.path;
  fmState('上传 0%');
  const d = await new Promise(res => {
    const x = new XMLHttpRequest();
    x.open('POST', fmURL('upload', {dir, overwrite: overwrite ? '1' : '0'}));
    x.upload.onprogress = ev => { if(ev.lengthComputable) fmState('上传 ' + Math.floor(ev.loaded * 100 / ev.total) + '%'); };
    x.onload = () => {
      if(x.status === 401){ location.reload(); return res({error: '登录已过期'}); }
      let j = {};
      try{ j = JSON.parse(x.responseText); }catch(e){}
      if(x.status >= 400 && !j.error) j.error = x.status === 413 ? '超过上传上限' : 'HTTP ' + x.status;
      res(j);
    };
    x.onerror = () => res({error: '网络错误'});
    x.send(fd);
  });
  const inp = $('#fmFile');
  if(inp) inp.value = '';
  fmState('');
  if(d.error) toast(d.error, true);
  else toast('已上传 ' + (d.saved || []).length + ' 个');
  if(fm.path === dir) fmLoad(dir);
}

function fmParent(){
  if(fm.path === '/') return;
  const i = fm.path.lastIndexOf('/');
  fmLoad(i <= 0 ? '/' : fm.path.slice(0, i));
}

function initFiles(){
  const on = (sel, fn) => { const b = $(sel); if(b) b.onclick = fn; };
  on('#tvFiles', fmOpen);
  on('#fmUp', fmParent);
  on('#fmGo', fmGoTyped);
  on('#fmRefresh', () => fmLoad(fm.path));
  on('#fmNewFile', () => fmNew(false));
  on('#fmNewDir', () => fmNew(true));
  on('#fmUpload', () => { const f = $('#fmFile'); if(f && f.click) f.click(); });
  on('#fmeSave', fmEditSave);
  on('#fmeClose', fmEditClose);
  const f = $('#fmFile');
  if(f && f.addEventListener) f.addEventListener('change', () => fmUpload(f.files));
  const p = $('#fmPath');
  if(p && p.addEventListener) p.addEventListener('keydown', e => { if(e.key === 'Enter') fmGoTyped(); });
  const t = $('#fmeText');
  if(t && t.addEventListener) t.addEventListener('keydown', e => {
    if((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')){ e.preventDefault(); fmEditSave(); }
  });
}

if(typeof document !== 'undefined') document.addEventListener('click', e => {
  const t = e.target && e.target.closest ? e.target : null;
  if(!t || !t.closest('#fmList')) return;
  let b;
  if(t.closest('[data-fmmore]')) fmMore();
  else if((b = t.closest('[data-fmo]'))) fmEnter(+b.dataset.fmo);
  else if((b = t.closest('[data-fmdl]'))) fmDownload(+b.dataset.fmdl);
  else if((b = t.closest('[data-fmmv]'))) fmRename(+b.dataset.fmmv);
  else if((b = t.closest('[data-fmrm]'))) fmDelete(+b.dataset.fmrm);
});
