/* 「VPS / 设置」的 12 小时安全验证（v1.7.21）。
   点顶部 VPS 或设置、开终端、开 SSH 时先过一次身份验证：绑了通行密钥就默认走通行密钥
   （主按钮），没绑就直接给密码框；下方永远能切换到另一种方式。
   验证过了服务端在当前登录会话上记 12 小时，前端也记一份，省得每次都问。
   依赖 app.js 的 $ / openModal / closeModal / toast，admin.js 的 postJSON，
   passkey.js 的 pkState / pkUnlock / pkErrMsg。 */

var unlockLeft = 0, unlockAt = 0;   // 本地缓存的剩余秒数
var unlockPK = false, unlockTOTP = false, unlockPkHint = '';
var unlockWaits = [];               // 等着验证结果的调用方
var unlockBusy = false;

function unlockValid(){
  return unlockLeft > 0 && Date.now() < unlockAt + unlockLeft * 1000;
}

function unlockReset(){
  unlockLeft = 0; unlockAt = 0;
}

// 问服务端当前解锁状态（顺带拿到有没有通行密钥 / 两步验证）。
async function unlockState(force){
  if(!force && unlockValid()) return true;
  let d = null;
  try{
    const r = await fetch('api/unlock', {headers: {'Accept': 'application/json'}});
    d = await r.json();
  }catch(e){ d = null; }
  if(!d || d.ok !== true) return unlockValid();
  unlockPK = !!d.passkey;
  unlockTOTP = !!d.totp;
  unlockPkHint = d.passkey_hint || '';
  unlockLeft = d.unlocked ? (Number(d.left) || 0) : 0;
  unlockAt = Date.now();
  return !!d.unlocked;
}

// 已解锁返回 true；没解锁弹验证窗，验证通过返回 true，取消返回 false。
async function requireUnlock(){
  if(await unlockState()) return true;
  return openUnlockBox();
}

function unlockErr(msg){
  const el = $('#unlockErr');
  if(el) el.textContent = msg || '';
}

// 通行密钥能不能用：服务端说绑过，浏览器这边也得支持（IP 访问 / 非 HTTPS 用不了）
function unlockCanPK(){
  if(!unlockPK) return false;
  try{ return !pkState(); }catch(e){ return false; }
}

// 默认视图：有通行密钥先给通行密钥（主按钮），否则直接口令框
function unlockShow(view){
  const pk = $('#unlockPk'), pw = $('#unlockPw');
  const canPK = unlockCanPK();
  const v = view === 'pw' || !canPK ? 'pw' : 'pk';
  if(pk) pk.hidden = v !== 'pk';
  if(pw) pw.hidden = v !== 'pw';
  const hint = $('#unlockHint');
  if(hint){
    hint.textContent = v === 'pk'
      ? '用这台设备上已绑定的通行密钥验证一次，12 小时内不再询问。'
      : (unlockPK && !canPK
        ? ('这台设备上用不了通行密钥（' + (pkState() || unlockPkHint || '浏览器不支持') + '），请输面板口令。')
        : '输入面板口令验证一次，12 小时内不再询问。');
  }
  const swapPk = $('#unlockPkSwapWrap');
  if(swapPk) swapPk.hidden = !canPK;
  const codeWrap = $('#unlockCodeWrap');
  if(codeWrap) codeWrap.hidden = !unlockTOTP || v !== 'pw';
  const pkst = $('#unlockPkState');
  if(pkst){
    const why = unlockPK && !canPK ? (pkState() || unlockPkHint || '') : '';
    pkst.textContent = why;
    pkst.hidden = !why;
  }
  unlockErr('');
}

function unlockDone(ok, d){
  if(ok && d && typeof d.left === 'number'){
    unlockLeft = Number(d.left) || 0;
    unlockAt = Date.now();
  }
  if(!ok && !unlockValid()) unlockReset();
  closeModal('unlockbox');
  const waits = unlockWaits;
  unlockWaits = [];
  waits.forEach(fn => { try{ fn(!!ok); }catch(e){} });
}

// 打开验证窗，返回 Promise<boolean>。已经开着就只挂个回调。
function openUnlockBox(){
  return new Promise(res => {
    unlockWaits.push(res);
    const box = $('#unlockbox');
    if(box && box.classList && box.classList.contains('open')) return;
    const pw = $('#unlockPass'), code = $('#unlockCode');
    if(pw) pw.value = '';
    if(code) code.value = '';
    unlockShow('');
    openModal('unlockbox');
    setTimeout(() => {
      try{
        if(unlockCanPK()) $('#unlockPkGo').focus();
        else $('#unlockPass').focus();
      }catch(e){}
    }, 60);
  });
}

async function unlockByPasskey(){
  if(unlockBusy) return;
  unlockBusy = true;
  const b = $('#unlockPkGo');
  if(b) b.disabled = true;
  unlockErr('');
  try{
    const d = await pkUnlock();
    unlockDone(true, d);
  }catch(e){
    unlockErr(pkErrMsg(e));
  }
  unlockBusy = false;
  if(b) b.disabled = false;
}

async function unlockByPassword(){
  if(unlockBusy) return;
  const pw = (($('#unlockPass') || {}).value || '').trim();
  const code = (($('#unlockCode') || {}).value || '').trim();
  if(!pw) return unlockErr('请填面板口令');
  if(unlockTOTP && !code) return unlockErr('请填两步验证码');
  unlockBusy = true;
  const b = $('#unlockGo');
  if(b) b.disabled = true;
  unlockErr('');
  let d;
  try{ d = await postJSON('/api/unlock/password', {password: pw, code}, 'local'); }
  catch(e){ d = {error: '请求失败'}; }
  unlockBusy = false;
  if(b) b.disabled = false;
  if(d && d.error){
    unlockErr(d.error);
    if(d.need_unlock) { /* 还是没解锁：留在窗口里让人重试 */ }
    return;
  }
  unlockDone(true, d);
  toast('已验证，12 小时内不再询问');
}

function initUnlock(){
  const pkGo = $('#unlockPkGo');
  if(pkGo) pkGo.onclick = unlockByPasskey;
  const go = $('#unlockGo');
  if(go) go.onclick = unlockByPassword;
  const swapPw = $('#unlockPwSwap');
  if(swapPw) swapPw.onclick = () => { unlockShow('pw'); try{ $('#unlockPass').focus(); }catch(e){} };
  const swapPk = $('#unlockPkSwap');
  if(swapPk) swapPk.onclick = () => { unlockShow('pk'); try{ $('#unlockPkGo').focus(); }catch(e){} };
  const pass = $('#unlockPass');
  if(pass && pass.addEventListener) pass.addEventListener('keydown', e => {
    if(e.key === 'Enter'){ e.preventDefault(); unlockByPassword(); }
  });
  const code = $('#unlockCode');
  if(code && code.addEventListener) code.addEventListener('keydown', e => {
    if(e.key === 'Enter'){ e.preventDefault(); unlockByPassword(); }
  });
  // 用右上角关闭 / 取消关掉：算取消，等着的调用方不再执行
  if(typeof document !== 'undefined' && document.addEventListener){
    document.addEventListener('click', e => {
      const t = e.target && e.target.closest ? e.target : null;
      if(!t) return;
      const c = t.closest('[data-close="unlockbox"]');
      if(c) unlockDone(false);
    });
  }
  // 页面打开时问一次（已解锁就不用等第一次点击）
  unlockState();
}
