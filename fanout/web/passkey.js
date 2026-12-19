/* 通行密钥（WebAuthn）：base64url 转换、create/get 封装。
   登录页和主页面共用（都以带 nonce 的内联脚本嵌入，不用内联事件属性）。
   请求一律走相对路径（界面挂在随机访问路径下）。 */

function pkB64ToBuf(s){
  s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  while(s.length % 4) s += '=';
  const bin = atob(s);
  const b = new Uint8Array(bin.length);
  for(let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b.buffer;
}

function pkBufToB64(buf){
  const b = new Uint8Array(buf);
  let s = '';
  for(let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// 浏览器不认 IP 做 RP ID：IPv4、IPv6（含方括号）一律算 IP
function pkIsIPHost(h){
  h = String(h || '').replace(/^\[|\]$/g, '');
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(':') >= 0;
}

function pkSupported(){
  return typeof window !== 'undefined' && !!window.PublicKeyCredential &&
    typeof navigator !== 'undefined' && !!navigator.credentials && !!navigator.credentials.get;
}

// 用不了时返回简短原因，能用返回 ''
function pkState(){
  if(pkIsIPHost(location.hostname)) return '需用域名访问';
  if(location.protocol !== 'https:') return '需用 HTTPS 访问';
  if(!pkSupported()) return '浏览器不支持';
  return '';
}

function pkDescs(list){
  return (list || []).map(c => Object.assign({}, c, {id: pkB64ToBuf(c.id)}));
}

function pkCreateOpts(o){
  const p = Object.assign({}, (o && o.publicKey) || {});
  p.challenge = pkB64ToBuf(p.challenge);
  p.user = Object.assign({}, p.user, {id: pkB64ToBuf(p.user && p.user.id)});
  if(p.excludeCredentials) p.excludeCredentials = pkDescs(p.excludeCredentials);
  return {publicKey: p};
}

function pkGetOpts(o){
  const p = Object.assign({}, (o && o.publicKey) || {});
  p.challenge = pkB64ToBuf(p.challenge);
  if(p.allowCredentials) p.allowCredentials = pkDescs(p.allowCredentials);
  return {publicKey: p};
}

function pkCredJSON(c){
  const r = c.response;
  const out = {id: c.id, rawId: pkBufToB64(c.rawId), type: c.type,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
    response: {clientDataJSON: pkBufToB64(r.clientDataJSON)}};
  if(c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
  if(r.attestationObject){
    out.response.attestationObject = pkBufToB64(r.attestationObject);
    if(r.getTransports) try{ out.response.transports = r.getTransports(); }catch(e){}
  } else {
    out.response.authenticatorData = pkBufToB64(r.authenticatorData);
    out.response.signature = pkBufToB64(r.signature);
    if(r.userHandle) out.response.userHandle = pkBufToB64(r.userHandle);
  }
  return out;
}

function pkErrMsg(e){
  if(e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) return '已取消';
  if(e && e.name === 'InvalidStateError') return '已添加过';
  if(e && e.name === 'SecurityError') return '需用域名访问';
  return (e && e.message) || '失败';
}

async function pkPost(url, body){
  const r = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body === undefined ? {} : body)});
  const d = await r.json().catch(() => ({}));
  if(!r.ok || d.error) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}

// 登录页：可发现凭据，不用填用户名
async function pkLogin(){
  const o = await pkPost('login/passkey/begin');
  const c = await navigator.credentials.get(pkGetOpts(o));
  return pkPost('login/passkey/finish', pkCredJSON(c));
}

// 设置：先用口令或验证码再确认，再让设备创建
async function pkRegister(name, password, code){
  const o = await pkPost('api/settings/passkeys/begin', {name, password, code});
  const c = await navigator.credentials.create(pkCreateOpts(o));
  return pkPost('api/settings/passkeys/finish', pkCredJSON(c));
}

// 「VPS / 设置」的 12 小时安全验证（v1.7.21）：已登录会话再验一次通行密钥
async function pkUnlock(){
  const o = await pkPost('api/unlock/passkey/begin');
  const c = await navigator.credentials.get(pkGetOpts(o));
  return pkPost('api/unlock/passkey/finish', pkCredJSON(c));
}

