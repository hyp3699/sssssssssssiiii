// 用最小 DOM 桩跑一遍前端渲染，验证新标签页不会抛错、也不漏关键信息。
// 运行：node web/test_ui.mjs
import fs from 'node:fs';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';

class El {
  constructor(id = '') {
    this.id = id;
    this._html = '';
    this.textContent = '';
    this.value = '';
    this.hidden = false;
    this.disabled = false;
    this.dataset = {};
    this.style = {};
    this.children = [];
    this._classes = new Set();
    this.classList = {
      add: (c) => this._classes.add(c),
      remove: (c) => this._classes.delete(c),
      toggle: (c, on) => { if (on === undefined) { this._classes.has(c) ? this._classes.delete(c) : this._classes.add(c); } else if (on) this._classes.add(c); else this._classes.delete(c); },
      contains: (c) => this._classes.has(c),
    };
  }
  get innerHTML() { return this._html; }
  set innerHTML(v) { this._html = String(v); }
  set onclick(fn) { this._onclick = fn; }
  get onclick() { return this._onclick; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
  appendChild(c) { this.children.push(c); }
  insertAdjacentHTML(pos, html) { this._html += String(html); }
  addEventListener() {}
  setAttribute(k, v) { (this.attrs || (this.attrs = {}))[k] = String(v); }
  getAttribute(k) { return this.attrs && k in this.attrs ? this.attrs[k] : null; }
}

const els = new Map();
function el(sel) {
  const key = String(sel).replace(/^#/, '');
  if (!els.has(key)) els.set(key, new El(key));
  return els.get(key);
}

const docListeners = [];
const document = {
  readyState: 'complete',
  querySelector: (sel) => el(sel),
  querySelectorAll: () => [],
  getElementById: (id) => el(id),
  addEventListener: (t, fn, cap) => { docListeners.push([t, fn, cap === true || !!(cap && cap.capture)]); },
  createElement: () => new El(),
  activeElement: null,
  body: new El('body'),
};
const store = new Map();
const localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
};
const responses = {};
// v1.7.21：「VPS / 设置」的 12 小时安全验证锁默认当已解锁，锁相关用例自己改
// （不这样的话点 VPS / 设置会先弹验证窗）
responses['api/unlock'] = {ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false};
const fetch = async (url) => ({
  ok: true,
  status: 200,
  json: async () => (responses[url] || { error: '没有这个接口：' + url }),
});

const win = {
  document, localStorage, fetch,
  confirm: () => true,
  alert: () => {},
  scrollTo: () => {},
  setTimeout: (fn) => { try { fn(); } catch (e) {} return 0; },
  clearTimeout: () => {},
  location: { href: '' },
  navigator: { clipboard: { writeText: async () => {} } },
};
win.window = win;

const ctx = vm.createContext({
  ...win,
  console,
  URL,
  URLSearchParams,
  atob,
  btoa,
  Uint8Array,
  fetch,
  setTimeout: win.setTimeout,
  clearTimeout: win.clearTimeout,
  setInterval: () => 0,
  clearInterval: () => {},
  requestAnimationFrame: (fn) => 0,
});

function load(path) {
  const code = fs.readFileSync(path, 'utf8');
  vm.runInContext(code, ctx, { filename: path });
}

load('web/passkey.js');
load('web/unlock.js');
load('web/app.js');
load('web/servers.js');
load('web/term.js');
load('web/xusers.js');
load('web/files.js');
load('web/fw.js');
load('web/ssh.js');
load('web/admin.js');

function assert(cond, msg) {
  if (!cond) {
    console.error('✗ ' + msg);
    process.exitCode = 1;
  } else {
    console.log('✓ ' + msg);
  }
}

// ---- 节点卡片 ----
ctx.nodesState = {
  nodes: [{
    file: 'vless-reality-1.json', kind: 'vless-reality', number: 1, tag: 'vless-reality-1',
    protocol: 'vless', port: 23456, listen: '::', users: [{ name: 'u1', uuid: 'x' }],
    tls: true, reality: true, sni: 'www.iij.ad.jp', port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: false, hop_on: false, obfs_on: false, links: ['vless://x@1.2.3.4:1#n'],
  }, {
    file: 'hysteria2-1.json', kind: 'hysteria2', number: 1, tag: 'hysteria2-1',
    protocol: 'hysteria2', port: 23457, users: [], port_ok: { tcp: false, udp: false },
    cdn_domains: ['cdn.example.com'], quick: false,
    hop_on: true, hop_range: '20000-20100', obfs_on: true, obfs_type: 'gecko',
    obfs_server_min: 400, obfs_server_max: 1100, obfs_client_min: 350, obfs_client_max: 1050, links: [],
  }, {
    file: 'vmess-ws-1.json', kind: 'vmess-ws', number: 1, tag: 'vmess-ws-1',
    protocol: 'vmess', port: 8101, listen: '127.0.0.1', users: [{ name: 'u1', uuid: 'y' }], port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: true, quick_on: true, quick_domain: 'a.trycloudflare.com', links: [],
  }],
  kinds: [{ kind: 'vless-reality', label: 'VLESS Reality', proto: 'vless', tls: 'reality', net: 'tcp', note: '最常用' }],
  reality_sites: ['www.iij.ad.jp'],
  cert_domains: ['node.example.com'],
};
ctx.renderNodes();
const nodeHTML = el('#nodes').innerHTML;
assert(nodeHTML.includes('vless-reality-1'), '节点卡片显示 tag');
assert(nodeHTML.includes('TCP 已放行'), '节点卡片显示端口放行状态');
assert(nodeHTML.includes('UDP 未放行'), 'hy2 未放行时标红');
assert(el('#quicknodes').innerHTML.includes('隧道运行中'), 'cf隧道标记');
assert(nodeHTML.includes('CDN'), 'CDN 标记');
assert(el('#ncount').textContent.includes('2'), '节点数量统计（cf隧道不计入普通节点）');
const qSheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[2], '{}');
assert(qSheet.includes('cf隧道') && !qSheet.includes('临时隧道') && !qSheet.includes('开启 CDN'), 'cf隧道面板改名后无“临时隧道”残留');
assert(qSheet.indexOf('设备连接数量') < qSheet.indexOf('nact3') &&
  qSheet.includes('id="nPortOpen"') && qSheet.includes('id="nFwOpen"') && qSheet.includes('id="nProvOpen"') &&
  (qSheet.match(/id="nProvOpen"/g) || []).length === 1,
  '临时隧道设备连接数量下面有修改端口/端口管理/连接限制三按钮，连接限制只有一个');
{
  const mq = qSheet.match(/<div class="nact3">([\s\S]*?)<\/div>/);
  const ql = mq ? [...mq[1].matchAll(/<button[^>]*>([^<]+)<\/button>/g)].map(x => x[1]) : [];
  assert(ql.join('|') === '修改端口|端口管理|连接限制', '临时隧道三按钮同一行顺序：修改端口 / 端口管理 / 连接限制');
}
const rSheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[0], '{}');
assert(!rSheet.includes('nQuickStart'), '普通节点面板里没有 cf隧道');
assert(el('#qcount').textContent.includes('1'), 'cf隧道单独一栏');
assert(!el('#nodes').innerHTML.includes('a.trycloudflare.com') && el('#quicknodes').innerHTML.includes('a.trycloudflare.com'), 'cf隧道不混在普通节点里');

// ---- WireGuard 节点卡片与管理弹窗 ----
const wgNode = {
  file: 'wireguard-1.json', kind: 'wireguard', number: 1, tag: 'wireguard-1',
  protocol: 'wireguard', port: 51820, listen: '::',
  users: [{ name: 'wireguard-user1', username: '10.66.66.2/32' }, { name: 'alice', username: '10.66.66.3/32' }],
  port_ok: { tcp: false, udp: true }, cdn_domains: [], quick: false,
  wg_subnet: '10.66.66.0/24', wg_mtu: 1280, wg_server_pub: 'SERVERPUBKEY=',
  links: ['wg://203.0.113.9:51820?private_key=AAA%3D&local_address=10.66.66.2/32&mtu=1280&public_key=SERVERPUBKEY%3D&persistent_keepalive_interval=25#wireguard'],
};
assert(ctx.nodeBadges(wgNode).includes('UDP 已放行'), 'WireGuard 卡片显示 UDP 放行状态');
const wgSheet = ctx.nodeSheetHTML(wgNode, '{}');
assert(wgSheet.includes('隧道网段 10.66.66.0/24') && wgSheet.includes('服务端公钥 SERVERPUBKEY='), 'WireGuard 弹窗显示网段与服务端公钥');
assert(wgSheet.includes('id="nMTU"') && wgSheet.includes('id="nMTUSave"') && wgSheet.includes('id="nWGLinks"'), 'WireGuard 弹窗有 MTU 编辑与用户链接入口');
assert(wgSheet.includes('限速/流量不支持') && wgSheet.includes('disabled'), 'WireGuard 用户行限速入口禁用并说明');
assert(wgSheet.includes('>换密钥</button>') && !wgSheet.includes('>换 UUID</button>'), 'WireGuard 用户行是换密钥不是换 UUID');
assert(wgSheet.includes('修改端口'), 'WireGuard 弹窗保留改端口');

// ---- 节点设备连接数量（整个节点合计，仍按不同来源 IP 计）----
const ipSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[0], { ip_limit: 2 }), '{}');
assert(ipSheet.includes('设备连接数量') && !ipSheet.includes('IP 限制') && ipSheet.includes('id="nIPLimit"') && ipSheet.includes('value="2"') && ipSheet.includes('id="nIPLimitSave"'), '节点弹窗有设备连接数量设置并回显上限');
// 节点 IP 限制长说明文案已整段删除（2026-12-24 huang 要求），不留缩短版。
assert(!ipSheet.includes('整个节点同时在线 IP 总上限') && !ipSheet.includes('全部用户合计') &&
  !ipSheet.includes('存量数值含义已变') && !ipSheet.includes('以前这里是每个用户的上限'),
  '节点设备连接数量长说明文案已删除');
assert(ctx.nodeBadges(Object.assign({}, ctx.nodesState.nodes[0], { ip_limit: 2 })).includes('节点设备连接数量上限 2'), '节点卡片显示节点设备连接数量上限标签');
const ipBlockedSheet = ctx.nodeSheetHTML(Object.assign({}, wgNode, { ip_limit_block: 'WireGuard 进来的来源地址是隧道内地址（每用户一个），认不出真实客户端 IP，节点设备连接数量上限不支持' }), '{}');
assert(ipBlockedSheet.includes('节点设备连接数量上限不支持') && ipBlockedSheet.includes('id="nIPLimitSave" disabled'), 'WG 节点设备连接数量入口禁用并说明');
// 旧内核 XFF 警告：后端文案原样显示，入口仍可用（警告不是禁用）。
const ipWarnText = '警告：当前内核版本旧，会采信客户端自带的 X-Forwarded-For，这类 HTTP 传输的来源 IP 可被伪造，设备连接数量可被绕过；换成新版 -xhttp-limiter 内核后默认不采信，警告自动消失';
const ipWarnSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[0], { ip_limit: 2, ip_limit_warn: ipWarnText }), '{}');
assert(ipWarnSheet.includes('X-Forwarded-For') && ipWarnSheet.includes('可被绕过'), '旧内核节点弹窗显示 XFF 伪造警告');
assert(ipWarnSheet.includes('id="nIPLimitSave"') && !ipWarnSheet.includes('id="nIPLimitSave" disabled'), '警告不禁用设备连接数量入口');
assert(!ipWarnSheet.includes('约 3 秒内断开'), '长说明里的轮询踢文案已删');
const ipConnSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[0], { ip_limit: 2, conn_ip_limit: true }), '{}');
assert(!ipConnSheet.includes('建立时直接拒绝') && !ipConnSheet.includes('90 秒宽限'), '长说明里的连接时拒绝文案已删');
assert(!ipConnSheet.includes('X-Forwarded-For'), '新内核无 XFF 警告');
// 长说明里的 CDN/隧道/SNI 解禁文案一并删除；旧内核禁用原因仍由
// 后端 ip_limit_block 文案说明（见下）。
assert(!ipSheet.includes('还原真实 IP') && !ipSheet.includes('同样受此限制') &&
  !ipSheet.includes('CDN 节点直连') && !ipSheet.includes('按直连的真实 IP 计'),
  '长说明里的 CDN/隧道/SNI 文案已删');
assert(!ipSheet.includes('不受此限制'), '旧文案「经 CDN 不受此限制」应删掉');
const ipOldCDNSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[0], {
  ip_limit_block: '该节点已开 CDN，当前内核不支持真实 IP 还原（trusted_source_header），认不出真实 IP，设备连接数量暂不支持；更新到新版 -xhttp-limiter 内核后可设',
}), '{}');
assert(ipOldCDNSheet.includes('trusted_source_header') && ipOldCDNSheet.includes('更新到新版') &&
  ipOldCDNSheet.includes('id="nIPLimitSave" disabled'), '旧内核 CDN 节点禁用并说明需更新内核');
// 存量已设上限 + 旧内核禁用：回显存量值、警告不生效、可填 0 关闭。
const ipStaleSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[0], {
  ip_limit: 3,
  ip_limit_block: '该节点已开 CDN，当前内核不支持真实 IP 还原（trusted_source_header），认不出真实 IP，设备连接数量暂不支持；更新到新版 -xhttp-limiter 内核后可设',
  ip_limit_warn: '警告：该节点已设设备连接数量上限，但当前内核不支持真实 IP 还原（trusted_source_header），经 CDN 进来的流量认不出真实 IP、限制暂时不生效；更新到新版 -xhttp-limiter 内核后对账自动恢复',
}), '{}');
assert(ipStaleSheet.includes('存量上限 3 当前不生效') && ipStaleSheet.includes('可填 0 关闭') &&
  ipStaleSheet.includes('value="3"') && !ipStaleSheet.includes('id="nIPLimitSave" disabled'),
  '存量限制旧内核下回显并可关闭');
assert(ipStaleSheet.includes('限制暂时不生效'), '存量限制旧内核显示不生效警告');

// ---- 后端详情面板 ----
const sheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[0], '{}');
assert(sheet.includes('修改端口') && sheet.includes('Reality 伪装域名'), '入站面板有端口与 Reality 区块');
assert(sheet.includes('data-uuid-rotate="u1"'), '入站面板能换 UUID');
assert(!sheet.includes('开启 CDN') && !sheet.includes('nCDNOpen'), 'vless-reality 不该出现 CDN 区块');
const hy2Sheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[1], '{}');
assert(hy2Sheet.includes('端口跳跃') && hy2Sheet.includes('混淆'), 'hy2 面板有跳跃与混淆');
assert(/端口跳跃<span[^>]*id="nHopRange"[^>]*>20000-20100<\/span>/.test(hy2Sheet), 'hy2 端口跳跃标签旁显示区间');
assert(ctx.nodeBadges(ctx.nodesState.nodes[1]).includes('端口跳跃 20000-20100'), 'hy2 卡片跳跃标签带区间');
assert(hy2Sheet.includes('value="20000"') && hy2Sheet.includes('value="20100"'), 'hy2 跳跃区间预填进输入框');
assert(hy2Sheet.includes('value="salamander"') && hy2Sheet.includes('value="gecko" selected'), 'hy2 混淆可选两种，当前类型选中');
assert(hy2Sheet.includes('nHopOff') && hy2Sheet.includes('nObfsOff') && hy2Sheet.includes('>修改<'), 'hy2 已开时有修改 / 关闭按钮');
assert(ctx.nodeBadges(ctx.nodesState.nodes[1]).includes('Gecko 混淆'), 'hy2 卡片标签带混淆类型');
const hy2Off = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[1], { hop_on: false, hop_range: '', obfs_on: false, obfs_type: '' }), '{}');
assert(hy2Off.includes('未开启') && !hy2Off.includes('nHopOff') && !hy2Off.includes('nObfsOff') && hy2Off.includes('>开启<'), 'hy2 未开时只有开启按钮');
assert(hy2Off.includes('value="salamander" selected'), 'hy2 未开混淆时默认选 Salamander');
assert(!hy2Sheet.includes('固定隧道'), 'hysteria2 没有固定隧道区块');
// Gecko 包长：存量节点显示现有两组值、包长区展开；未开混淆时收起
assert(hy2Sheet.includes('id="nPktBox">') && hy2Sheet.includes('id="nPktServerMin"') &&
  hy2Sheet.includes('value="400"') && hy2Sheet.includes('value="1100"') &&
  hy2Sheet.includes('value="350"') && hy2Sheet.includes('value="1050"') &&
  hy2Sheet.includes('id="nPktRandom">再次随机<'), 'hy2 存量 Gecko 显示现有服务端/客户端包长与再次随机');
assert(hy2Off.includes('id="nPktBox" hidden'), 'hy2 未选 Gecko 时包长区收起');
{
  const inRange = (lo, hi) => hi >= 1000 && hi <= 1250 && lo >= 300 && lo <= hi - 250;
  let ok = true;
  for (let i = 0; i < 200; i++) { const [lo, hi] = ctx.geckoPktRandom(); if (!inRange(lo, hi)) ok = false; }
  assert(ok, 'gecko 随机包长公式范围 max 1000-1250、min 300..max-250');
  // 存量 Gecko 打开管理弹窗不自动重随机；点再次随机才换
  el('#nObfsType').value = 'gecko';
  el('#nPktServerMin').value = '400'; el('#nPktServerMax').value = '1100';
  el('#nPktClientMin').value = '350'; el('#nPktClientMax').value = '1050';
  ctx.bindNodeSheet(ctx.nodesState.nodes[1]);
  el('#nObfsType').onchange();
  assert(el('#nPktServerMin').value === '400' && el('#nPktClientMax').value === '1050',
    '存量 Gecko 切回 Gecko 不自动覆盖现有包长');
  el('#nPktServerMin').value = '1'; el('#nPktServerMax').value = '2';
  el('#nPktClientMin').value = '3'; el('#nPktClientMax').value = '4';
  el('#nPktRandom').onclick();
  assert(inRange(Number(el('#nPktServerMin').value), Number(el('#nPktServerMax').value)) &&
    inRange(Number(el('#nPktClientMin').value), Number(el('#nPktClientMax').value)),
    '再次随机重新抽两组包长且在公式范围内');
  // salamander 节点切到 Gecko 立即随机
  const salNode = Object.assign({}, ctx.nodesState.nodes[1], { obfs_type: 'salamander' });
  el('#nPktServerMin').value = '1'; el('#nPktServerMax').value = '2';
  el('#nPktClientMin').value = '3'; el('#nPktClientMax').value = '4';
  ctx.bindNodeSheet(salNode);
  el('#nObfsType').value = 'gecko';
  el('#nObfsType').onchange();
  assert(el('#nPktBox').hidden === false &&
    inRange(Number(el('#nPktServerMin').value), Number(el('#nPktServerMax').value)) &&
    inRange(Number(el('#nPktClientMin').value), Number(el('#nPktClientMax').value)),
    '管理弹窗切到 Gecko 立即随机两组包长');
}
// v1.7.11：HY2 参数区 / TUIC 拥塞 / VLESS flow / Trojan fallback 编辑区
const hy2ParamsSheet = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[1], {
  masquerade: { type: '', url: 'https://example.org' }, bbr_profile: 'aggressive', up_mbps: 50, down_mbps: 100, ignore_client_bw: true,
}), '{}');
assert(hy2ParamsSheet.includes('id="nMasqOn" checked') && hy2ParamsSheet.includes('value="https://example.org"'), 'hy2 面板回显 masquerade（Simple 已开启）');
// v1.7.12：masquerade 默认关；对象形态按类型回显
const hy2MasqOff = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[1], { masquerade: undefined }), '{}');
assert(hy2MasqOff.includes('id="nMasqOn">') && hy2MasqOff.includes('id="nMasqWrap" hidden'), 'hy2 masquerade 默认关、表单收起');
const hy2MasqProxy = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[1], {
  masquerade: { type: 'proxy', url: 'https://example.org', rewrite_host: true },
}), '{}');
assert(hy2MasqProxy.includes('value="proxy" selected') && hy2MasqProxy.includes('id="nMasqRewrite" checked'), 'hy2 masquerade proxy 形态回显');
const hy2MasqString = ctx.nodeSheetHTML(Object.assign({}, ctx.nodesState.nodes[1], {
  masquerade: { type: 'string', status_code: 404, content: 'not found', headers: { 'Content-Type': ['text/plain'] } },
}), '{}');
assert(hy2MasqString.includes('value="string" selected') && hy2MasqString.includes('value="404"') &&
  hy2MasqString.includes('not found') && hy2MasqString.includes('Content-Type: text/plain'), 'hy2 masquerade 固定响应形态回显');
assert(hy2ParamsSheet.includes('value="aggressive" selected') && hy2ParamsSheet.includes('id="nHy2ParamsSave"'), 'hy2 面板回显 bbr_profile 并有保存按钮');
assert(hy2ParamsSheet.includes('value="50"') && hy2ParamsSheet.includes('value="100"') && hy2ParamsSheet.includes('id="nIgnoreClientBW" checked'), 'hy2 面板回显带宽与忽略客户端带宽');
const tuicNode = { file: 'tuic-1.json', kind: 'tuic', number: 1, tag: 'tuic-1', protocol: 'tuic', port: 23460,
  users: [{ name: 'tuic-user1', uuid: 'u' }], port_ok: { tcp: false, udp: true }, cdn_domains: [], links: [], congestion: 'cubic' };
const tuicSheet = ctx.nodeSheetHTML(tuicNode, '{}');
assert(tuicSheet.includes('TUIC 拥塞控制') && tuicSheet.includes('value="cubic" selected') && tuicSheet.includes('id="nCongestionSave"'), 'TUIC 面板回显当前拥塞控制');
assert(ctx.nodeSheetHTML(Object.assign({}, tuicNode, { congestion: '' }), '{}').includes('value="bbr" selected'), 'TUIC 存量节点默认显示 bbr');
const flowNode = { file: 'vless-tcp-tls-1.json', kind: 'vless-tcp-tls', number: 1, tag: 'vless-tcp-tls-1', protocol: 'vless', port: 23461,
  users: [{ name: 'u1', uuid: 'x', flow: 'xtls-rprx-vision' }], port_ok: { tcp: true, udp: false }, cdn_domains: [], links: [], tls: true };
const flowSheet = ctx.nodeSheetHTML(flowNode, '{}');
assert(flowSheet.includes('<h3>流控</h3>') && flowSheet.includes('value="xtls-rprx-vision" selected') && flowSheet.includes('id="nFlowSave"'), 'VLESS TCP+TLS 面板回显 flow');
const realityFlowNode = Object.assign({}, flowNode, { file: 'vless-reality-1.json', kind: 'vless-reality', reality: true });
assert(ctx.nodeSheetHTML(realityFlowNode, '{}').includes('id="nFlowSave"'), 'Reality+TCP 面板也能改流控');
assert(!ctx.nodeSheetHTML(Object.assign({}, realityFlowNode, { enc_on: true, users: [{ name: 'u1', uuid: 'x' }] }), '{}').includes('id="nFlowSave"'), '开了加密且无流控时不显示流控');
assert(ctx.nodeSheetHTML(Object.assign({}, realityFlowNode, { enc_on: true }), '{}').includes('id="nFlowSave"'), '开了加密但还带 vision 的老节点显示流控好改回无');
ctx.nodesState.vision_enc = true;
assert(ctx.nodeSheetHTML(Object.assign({}, realityFlowNode, { enc_on: true, users: [{ name: 'u1', uuid: 'x' }] }), '{}').includes('id="nFlowSave"'), 'v1.7.28 内核支持 Vision+加密时，加密节点也能选流控');
ctx.nodesState.vision_enc = false;
assert(!ctx.nodeSheetHTML(Object.assign({}, flowNode, { kind: 'vless-ws' }), '{}').includes('id="nFlow"'), 'VLESS WS 面板没有 flow 区');
const trojanNode = { file: 'trojan-tcp-tls-1.json', kind: 'trojan-tcp-tls', number: 1, tag: 'trojan-tcp-tls-1', protocol: 'trojan', port: 23462,
  users: [{ name: 'u1', password: 'p' }], port_ok: { tcp: true, udp: false }, cdn_domains: [], links: [], tls: true,
  fallback_server: '127.0.0.1', fallback_port: 8080 };
const trojanSheet = ctx.nodeSheetHTML(trojanNode, '{}');
assert(trojanSheet.includes('Trojan fallback') && trojanSheet.includes('value="127.0.0.1"') && trojanSheet.includes('value="8080"') && trojanSheet.includes('id="nFallbackSave"'), 'Trojan 面板回显 fallback');
assert(!flowSheet.includes('Trojan fallback'), '非 Trojan 面板没有 fallback 区');
// v1.7.54：参数表单按功能分组（.fgrp）组间分隔线，全部协议统一，不只 HY2
const fgrpCount = h => (h.match(/class="fgrp"/g) || []).length;
assert(fgrpCount(hy2ParamsSheet) >= 7, 'HY2 管理区跳跃/混淆/伪装/bbr/带宽/忽略带宽/保存各一组');
assert(/<div class="fgrp"><label class="chk"><input[^>]*id="nMasqOn"/.test(hy2ParamsSheet)
  && hy2ParamsSheet.indexOf('nMasqType') > hy2ParamsSheet.indexOf('nMasqOn')
  && hy2ParamsSheet.indexOf('nBBRProfile') > hy2ParamsSheet.indexOf('nMasqHeaders'), '伪装开关与子字段同组，bbr 另起一组');
assert(fgrpCount(tuicSheet) >= 1 && fgrpCount(flowSheet) >= 1 && fgrpCount(trojanSheet) >= 1, 'TUIC/flow/Trojan 管理区有功能分组');
const createSrc = fs.readFileSync('web.go', 'utf8');
const nodeCreateBlock = createSrc.slice(createSrc.indexOf('id="nodecreate"'), createSrc.indexOf('id="nodesheet"'));
assert((nodeCreateBlock.match(/class="fgrp nccard"/g) || []).length >= 11, 'v1.7.59：添加入站表单升级为圆角暗底卡片式分组（11 张卡：VPS/基本/SNI/ShadowTLS/证书/HY2x2/TUIC/flow/fallback/WG）');
for (const t of ['基本设置', 'Reality 伪装', '证书', 'Hysteria2 · 传输', 'Hysteria2 · 性能', 'TUIC', 'VLESS 流控', 'Trojan fallback', 'WireGuard'])
  assert(nodeCreateBlock.includes(t), '添加入站卡片有分组小标题：' + t);
for (const id of ['ncProto', 'ncTransport', 'ncSecurity', 'ncPort', 'ncSNI', 'ncSelfSteal', 'ncHandshake', 'ncDomain', 'ncHop', 'ncObfs', 'ncBBRProfile', 'ncCongestion', 'ncFlow', 'ncFallbackServer', 'ncMTU'])
  assert(createSrc.includes('id="' + id + '"'), '添加入站分组后字段还在：' + id);
const adminCssV1758 = fs.readFileSync('web/admin.css', 'utf8');
assert(adminCssV1758.includes('.fgrp{border-top:1px solid var(--line)'), '节点管理等其他面板仍保留功能组细分隔线样式');
assert(adminCssV1758.includes('#nodecreate .fgrp{margin:0;border:1px solid var(--line);border-radius:10px;background:#12161d;padding:12px}'), '添加节点卡片为圆角暗底分组');
assert(adminCssV1758.includes('#nodecreate .fgrp>h3::before'), '添加节点卡片小标题带强调条');
assert(adminCssV1758.includes('#nodecreate .ncgrid{display:grid'), '添加节点短字段两列自适应排布');
const unifiedFootSelV1758 = '.modal:not(#srvbox):not(#srvadd):not(#srvedit):not(#srvrev):not(#sshbox):not(#sshedit):not(#termpick):not(#fwmgr):not(#fwkeys):not(#fwf2b):not(#fmbox):not(#fmedit):not(#unlockbox)';
assert(adminCssV1758.includes(unifiedFootSelV1758 + ' .sheet .foot{') && adminCssV1758.includes('display:flex;flex-wrap:wrap;align-items:stretch;gap:10px'), 'v1.7.60：全站非 VPS 弹窗底栏统一为等宽弹性大按钮');
assert(adminCssV1758.includes(unifiedFootSelV1758 + ' .sheet .foot>button{') && adminCssV1758.includes('flex:1 1 0;min-width:0;width:auto;min-height:42px;padding:10px 14px'), '底栏按钮等宽撑满、42px 高、10px 14px 内边距');
assert(adminCssV1758.includes('justify-content:center;border-radius:10px;font-size:14px;font-weight:500'), '底栏按钮圆角 10px、14px 字重 500 对齐添加入站图 1');
assert(adminCssV1758.includes(unifiedFootSelV1758 + ' .sheet .foot>.spacer{display:none}'), '底栏 spacer 不占位，按钮左右对称');
assert(adminCssV1758.includes(unifiedFootSelV1758 + ' .sheet .foot>.count:not(:empty){'), '底栏提示文字单独占行不挤按钮');
assert(!adminCssV1758.includes('#nodecreate .sheet .foot{') && !adminCssV1758.includes('.cfmodal .sheet .foot{') && !adminCssV1758.includes('#submgr .smfoot{display:grid'), '添加入站/CF/用户详情旧底栏特例已并入统一规则');
// v1.7.61：端口管理 #fwmanage、放行端口 #fwalllow、端口流量网速 新增/修改 #fwpm 三个弹窗也并入统一底栏
for (const id of ['fwmanage', 'fwalllow', 'fwpm'])
  assert(!unifiedFootSelV1758.includes(':not(#' + id + ')'), 'v1.7.61：' + id + ' 弹窗并入等宽大按钮底栏');
for (const id of ['fwmgr', 'fwkeys', 'fwf2b', 'fmbox', 'fmedit'])
  assert(unifiedFootSelV1758.includes(':not(#' + id + ')'), '其余 VPS/终端弹窗仍排除在统一底栏之外：' + id);

// ---- VLESS 加密开关 + CDN/隧道弹窗 ----
const wsNode = {
  file: 'vless-ws-1.json', kind: 'vless-ws', number: 1, tag: 'vless-ws-1',
  protocol: 'vless', port: 60001, listen: '::', users: [{ name: 'u1', uuid: 'x' }],
  tls: false, reality: false, port_ok: { tcp: true, udp: false },
  cdn_domains: [], quick: false, enc_on: false, links: ['vless://x@1.2.3.4:60001?encryption=none#n'],
};
const wsSheet = ctx.nodeSheetHTML(wsNode, '{}');
const rowStart = wsSheet.lastIndexOf('<div class="rowbtn">', wsSheet.indexOf('nEncToggle'));
const rowEnd = wsSheet.indexOf('</div>', wsSheet.indexOf('nEncToggle'));
const rowHtml = wsSheet.slice(rowStart, rowEnd);
assert(wsSheet.includes('nCDNOpen') && wsSheet.includes('nTunOpen') && wsSheet.includes('nEncToggle'), '扩展区有 CDN/隧道/加密三按钮');
{
  const mExt = wsSheet.match(/<div class="nextrow">([\s\S]*?)<\/div>/);
  const extLabels = mExt ? [...mExt[1].matchAll(/<button[^>]*>([^<]+)<\/button>/g)].map(x => x[1]) : [];
  assert(extLabels.length === 3 && extLabels[0] === '开启 CDN' && extLabels[1] === '开启隧道' && extLabels[2] === '开启 VLESS 加密',
    '扩展三按钮固定同一行：开启 CDN / 开启隧道 / 开启 VLESS 加密');
  const cssExt = fs.readFileSync('web/admin.css', 'utf8');
  assert(cssExt.includes('.nextrow{display:flex;flex-wrap:nowrap;gap:8px;width:100%}') &&
    /\.nextrow>button\{[\s\S]*?min-width:0;[\s\S]*?white-space:nowrap/.test(cssExt),
    '扩展三按钮 flex nowrap 不换行不溢出');
}
assert(!wsSheet.includes('nCDNZone') && !wsSheet.includes('nTunZone'), '节点面板里不再直接展开 CDN/隧道设置');
assert(rSheet.includes('nEncToggle') && !rSheet.includes('nCDNOpen'), 'vless-reality 只有加密按钮，没有 CDN');
ctx.infraState = { zones: [{ name: 'example.com' }] };
const cdnHtml = ctx.cdnBoxHTML(wsNode);
assert(cdnHtml.includes('nCDNZone') && cdnHtml.includes('nCDNPrefix') && cdnHtml.includes('nCDNOn') && cdnHtml.includes('nCDNTok'), 'CDN 弹窗里有域名下拉、前缀、开启按钮和凭证');
const tunHtml = ctx.tunBoxHTML(wsNode);
assert(tunHtml.includes('nTunZone') && tunHtml.includes('nTunPrefix') && tunHtml.includes('nTunOn') && tunHtml.includes('nTunTok'), '隧道弹窗里有域名下拉、前缀、开启按钮和凭证');
assert(fgrpCount(cdnHtml) >= 3 && fgrpCount(tunHtml) >= 3, 'CDN/隧道弹窗凭证与开启区按功能分组');
await ctx.openCDNBox(wsNode);
assert(el('#cdnbody').innerHTML.includes('nCDNZone'), 'CDN 弹窗能打开');
await ctx.openTunBox(wsNode);
assert(el('#tunbody').innerHTML.includes('nTunZone'), '隧道弹窗能打开');
wsNode.enc_on = true;
assert(ctx.nodeSheetHTML(wsNode, '{}').includes('关闭 VLESS 加密'), '已开加密时按钮变成关闭');

// ---- v1.5.26：cf隧道 3 种协议 + 切换协议弹窗 + 加密按钮 + 更新弹窗改小 ----
// v1.5.32：临时隧道只剩 3 种 WS，切换协议弹窗只列 3 种，没有 xhttp 选项；
// v1.5.31 加的 XHTTP 提示已删掉。
// 切换协议弹窗列 3 种，当前协议标出、不可点
const qswHtml = ctx.quickSwitchBoxHTML({ kind: 'vmess-ws', tag: 'vmess-ws-1' });
assert(ctx.quickKinds.length === 3, '临时隧道只剩 3 种协议');
for (const k of ctx.quickKinds) assert(qswHtml.includes(k), '切换协议弹窗列出 ' + k);
assert(!qswHtml.includes('xhttp'), '切换协议弹窗里没有 xhttp 选项');
assert(qswHtml.includes('data-qsw="vmess-ws" disabled'), '切换协议弹窗里当前协议不可点');
assert(!qswHtml.includes('data-qsw="vless-ws" disabled'), '切换协议弹窗里非当前协议可点');
assert(!qswHtml.includes('带不动实际流量') && !qswHtml.includes('XHTTP'), '切换协议弹窗里 XHTTP 提示已删掉');
// cf隧道面板：切换协议按钮 + VLESS 才有加密按钮
const qVless = Object.assign({}, wsNode, { file: 'vless-xhttp-1.json', kind: 'vless-xhttp', tag: 'vless-xhttp-1', protocol: 'vless', quick: true, quick_on: true, quick_domain: 'a.trycloudflare.com', enc_on: false });
const qVlessSheet = ctx.nodeSheetHTML(qVless, '{}');
assert(qVlessSheet.includes('nQuickSwitch') && qVlessSheet.includes('切换协议'), 'cf隧道面板有切换协议按钮');
assert(!qVlessSheet.includes('带不动实际流量'), 'XHTTP 隧道的管理页里 XHTTP 提示已删掉');
// v1.5.32：节点弹窗 cf隧道区只剩 3 个按钮一行——启动/重启（换域名）、
// 切换协议、开启 VLESS 加密；停止、重置 UUID/路径、诊断三个按钮去掉
// （系统页卡片上的停止/诊断还在）。
assert(!qVlessSheet.includes('nQuickStop'), '节点弹窗 cf隧道区里停止按钮已去掉');
assert(!qVlessSheet.includes('nQuickCreds'), '节点弹窗 cf隧道区里重置 UUID/路径按钮已去掉');
assert(!qVlessSheet.includes('nQuickDiag'), '节点弹窗 cf隧道区里诊断按钮已去掉');
assert(qVlessSheet.includes('nQuickStart') && qVlessSheet.includes('nQuickSwitch') && qVlessSheet.includes('nEncToggle'), '节点弹窗 cf隧道区只剩启动/切换协议/加密三个按钮');
assert(qVlessSheet.includes('nEncToggle') && qVlessSheet.includes('开启 VLESS 加密'), 'VLESS cf隧道入站的切换协议按钮右边有开启加密按钮');
assert(!qVlessSheet.includes('切到 VMess WS') && !qVlessSheet.includes('data-qswitch'), '旧的切协议按钮已删掉');
qVless.enc_on = true;
assert(ctx.nodeSheetHTML(qVless, '{}').includes('关闭 VLESS 加密'), 'VLESS cf隧道已开加密时按钮变成关闭');
const qVmessSheet = ctx.nodeSheetHTML(ctx.nodesState.nodes[2], '{}');
assert(qVmessSheet.includes('nQuickSwitch'), 'VMess cf隧道入站也有切换协议按钮');
assert(!qVmessSheet.includes('nEncToggle'), 'VMess cf隧道入站没有 VLESS 加密按钮');
const qTrojan = Object.assign({}, qVless, { file: 'trojan-xhttp-1.json', kind: 'trojan-xhttp', tag: 'trojan-xhttp-1', protocol: 'trojan', enc_on: false });
assert(!ctx.nodeSheetHTML(qTrojan, '{}').includes('nEncToggle'), 'Trojan cf隧道入站没有 VLESS 加密按钮');

// v1.5.27：节点管理弹窗的 cf隧道区显示最后失败原因，不只显示“未运行”
const qFail = Object.assign({}, ctx.nodesState.nodes[2], { quick_on: false, quick_domain: '', quick_last_fail: '2026-12-06 20:11:43\n45 秒内没拿到 cf隧道域名，日志：/etc/sing-box/quick/cf-quick-vmess-ws-1.log' });
const qFailSheet = ctx.nodeSheetHTML(qFail, '{}');
assert(qFailSheet.includes('nQuickFail') && qFailSheet.includes('45 秒内没拿到 cf隧道域名'), 'cf隧道启动失败时弹窗显示失败原因');
assert(!ctx.nodeSheetHTML(ctx.nodesState.nodes[2], '{}').includes('nQuickFail'), '没有失败时不显示失败原因');

// ---- v1.5.22：开 CDN / 开隧道能选已保存的凭证 ----
const cdnCreds = { creds: [
  { id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' },
  { id: 'eeeeffffgggghhhh', name: '备用', kind: 'global', hint: 'a@example.com / Global Key 1234…5678' },
], defaults: {} };
ctx.infraState.cfCreds = cdnCreds;
const cdnHtml2 = ctx.cdnBoxHTML(wsNode);
assert(cdnHtml2.includes('nCDNCred'), 'CDN 弹窗里有已保存凭证下拉');
assert(cdnHtml2.includes('主站') && cdnHtml2.includes('备用'), 'CDN 弹窗列出全部已保存凭证');
assert(cdnHtml2.includes('Token abcd…wxyz') && cdnHtml2.includes('Global Key'), 'CDN 弹窗凭证显示类型与掩码');
assert(cdnHtml2.indexOf('value="aaaabbbbccccdddd"') < cdnHtml2.indexOf('value="eeeeffffgggghhhh"'), '默认选中第一条命名凭证');
const tunHtml2 = ctx.tunBoxHTML(wsNode);
assert(tunHtml2.includes('nTunCred') && tunHtml2.includes('主站') && tunHtml2.includes('备用'), '隧道弹窗里也有已保存凭证下拉');
ctx.infraState.cfCreds = { creds: [], defaults: {} };
assert(ctx.cdnBoxHTML(wsNode).includes('还没有已保存的凭证'), '没有已保存凭证时下拉显示提示而不是空');
ctx.infraState.cfCreds = cdnCreds;
// 选一条已保存凭证开 CDN：请求里带它的 cred_id，不带一次性字段
responses['api/cf/creds'] = cdnCreds;
let cdnBodies = [];
const realFetchCdn = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/nodes/cdn' && opts && opts.body) cdnBodies.push(opts.body);
  const r = await realFetchCdn(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.openCDNBox(wsNode);
el('#nCDNZone').value = 'example.com';
el('#nCDNCred').value = 'eeeeffffgggghhhh';
el('#nCDNTok').value = ''; el('#nCDNMail').value = ''; el('#nCDNKey').value = '';
await el('#nCDNOn').onclick();
assert(cdnBodies.length === 1 && JSON.parse(cdnBodies[0]).cred_id === 'eeeeffffgggghhhh', '选已保存凭证开 CDN 时发它的 cred_id');
assert(cdnBodies.length === 1 && JSON.parse(cdnBodies[0]).zone === 'example.com', '开 CDN 请求带选中的域名');
// 临时填写优先于已保存凭证
el('#nCDNTok').value = 'once-token-1234567890abcdefghij';
await el('#nCDNOn').onclick();
assert(cdnBodies.length === 2 && JSON.parse(cdnBodies[1]).cf_token === 'once-token-1234567890abcdefghij' && !JSON.parse(cdnBodies[1]).cred_id, '填了临时凭证时优先用它，不发 cred_id');
// 两者都不填：报错“先选一个凭证”，不发请求
el('#nCDNTok').value = ''; el('#nCDNMail').value = ''; el('#nCDNKey').value = '';
el('#nCDNCred').value = '';
await el('#nCDNOn').onclick();
assert(cdnBodies.length === 2, '两者都不填时不开 CDN、不发请求');
assert(el('#toast').textContent.includes('先选一个凭证'), '两者都不填时提示先选一个凭证');
// 用选中的凭证读域名：发 cred_id
el('#nCDNCred').value = 'aaaabbbbccccdddd';
let zoneBodies = [];
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf/zones' && opts && opts.body) zoneBodies.push(opts.body);
  const r = await realFetchCdn(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
responses['api/cf/zones'] = { zones: [{ name: 'example.com' }, { name: 'example.org' }] };
await ctx.cfCredLoadZones('nCDN', ['#nCDNZone']);
assert(zoneBodies.length === 1 && JSON.parse(zoneBodies[0]).cred_id === 'aaaabbbbccccdddd', '用选中的凭证读域名时发它的 cred_id');
ctx.fetch = realFetchCdn;

// ---- 节点证书 ----
const certNode = {
  file: 'vless-ws-2.json', kind: 'vless-ws', number: 2, tag: 'vless-ws-2',
  protocol: 'vless', port: 60002, listen: '::', users: [], port_ok: { tcp: true, udp: false },
  cdn_domains: [], quick: false, enc_on: false, links: [],
  cert_eligible: true, cert_domain: 'node.example.com', cert_kind: 'domain',
};
ctx.nodesState.nodes.push(certNode);
ctx.renderNodes();
// v1.5.15：节点卡片不显示证书域名，证书只在点“管理”进去的入站面板里显示
assert(!el('#nodes').innerHTML.includes('证书：node.example.com'), '节点卡片不显示证书域名');
assert(!el('#nodes').innerHTML.includes('证书：'), '节点卡片不显示任何证书信息');
ctx.nodeCertOpts = { current: { domain: 'node.example.com', kind: 'domain', days: 100 } };
const certSheet = ctx.nodeSheetHTML(certNode, '{}');
assert(certSheet.includes('更换证书'), '可绑证书的入站面板有证书区块与更换按钮');
assert(certSheet.includes('当前证书：node.example.com（域名）'), '入站面板显示当前证书与类型');
assert(certSheet.includes('剩 100 天'), '入站面板显示当前证书剩余天数');
assert(certSheet.includes('nCertUnbind'), 'WS 入站有解绑按钮');
assert(certSheet.includes('nCertChange'), '入站面板有更换证书按钮');
const domNode = Object.assign({}, certNode, { file: 'xhttp-udp-tls-1.json', kind: 'xhttp-udp-tls', tag: 'xhttp-udp-tls-1' });
const domSheet = ctx.nodeSheetHTML(domNode, '{}');
assert(domSheet.includes('更换证书') && !domSheet.includes('nCertUnbind'), 'domain 类入站没有解绑按钮');
const flowTlsNode = Object.assign({}, certNode, { file: 'vless-tcp-tls-1.json', kind: 'vless-tcp-tls', tag: 'vless-tcp-tls-1' });
const flowTlsSheet = ctx.nodeSheetHTML(flowTlsNode, '{}');
assert(flowTlsSheet.includes('更换证书') && flowTlsSheet.includes('nCertUnbind'), 'VLESS TCP+TLS 支持自签，有解绑按钮');
const rSheet2 = ctx.nodeSheetHTML(ctx.nodesState.nodes[0], '{}');
assert(!rSheet2.includes('nCertChange'), 'Reality 入站没有证书入口');
assert(!rSheet2.includes('证书'), 'Reality 入站面板不出现证书区块');
const unboundNode = Object.assign({}, certNode, { file: 'vless-ws-3.json', kind: 'vless-ws', tag: 'vless-ws-3', cert_domain: '', cert_kind: '' });
ctx.nodeCertOpts = { current: null };
assert(ctx.nodeSheetHTML(unboundNode, '{}').includes('添加证书'), '未绑证书的入站面板显示添加证书');
assert(ctx.nodeSheetHTML(unboundNode, '{}').includes('未绑定证书'), '未绑证书的入站面板显示未绑定');
// 证书选择列表：可用组才有标题，空组显示“暂无”；
// v1.5.17：不可用的组直接不显示（不置灰、不列原因）——
// 比如 VLESS 入站不能选自签证书，自签组根本不出现。
const certOpts = {
  eligible: true,
  current: { domain: 'node.example.com', kind: 'domain', days: 100 },
  types: [
    { type: 'self', available: false, reason: '自签证书不能用在这个入站上', certs: [] },
    { type: 'domain', available: true, certs: [{ domain: 'node.example.com', days: 100, not_after: '2027-01-01' }, { domain: 'other.example.com', days: 50, not_after: '2026-06-01' }] },
    { type: 'ip', available: true, certs: [] },
  ],
};
const ncHTML = ctx.nodeCertBoxHTML(certOpts);
assert(!ncHTML.includes('自签证书'), '不可用的证书组直接不显示（VLESS 不能选自签）');
assert(!ncHTML.includes('自签证书不能用在这个入站上'), '不可用的组不列原因');
assert(!ncHTML.includes('opacity:.55'), '不可用的组不置灰显示');
assert(ncHTML.includes('域名证书') && ncHTML.includes('IP 证书'), '可用组有标题');
assert(ncHTML.includes('暂无'), '没有可用证书的组显示“暂无”');
assert(ncHTML.includes('value="node.example.com" checked'), '当前证书默认选中');
assert(ncHTML.includes('other.example.com'), '域名证书组列出全部证书');
// 自签组可用时列出自签证书一项
const ncHTML2 = ctx.nodeCertBoxHTML({ eligible: true, current: null, types: [
  { type: 'self', available: true, certs: [{ domain: 'self', label: '自签证书', days: 3650 }] },
  { type: 'domain', available: true, certs: [] },
  { type: 'ip', available: true, certs: [] },
]});
assert(ncHTML2.includes('value="self"'), '自签证书选项的值是 self');
// v1.5.18：自签组能列多张（共享 + 指定域名），默认选中按域名区分
const ncHTML3 = ctx.nodeCertBoxHTML({ eligible: true, current: { domain: 'self.example.com', kind: 'self', days: 3000 }, types: [
  { type: 'self', available: true, certs: [{ domain: 'self', label: '自签证书', days: 3650 }, { domain: 'self.example.com', label: 'self.example.com（自签）', days: 3000 }] },
  { type: 'domain', available: true, certs: [] },
  { type: 'ip', available: true, certs: [] },
]});
assert(ncHTML3.includes('value="self"') && ncHTML3.includes('value="self.example.com"'), '自签组列出共享与指定域名两张证书');
assert(ncHTML3.includes('value="self.example.com" checked'), '当前绑的是指定域名自签时默认选中它');
assert(!ncHTML3.includes('value="self" checked'), '共享自签那项不该被选中');
// 确认绑定发 bind 与选中的证书域名
let lastCertBody = null;
const realFetch3 = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/nodes/cert' && opts && opts.body) {
    lastCertBody = opts.body;
    return { ok: true, status: 200, json: async () => ({ node: certNode }) };
  }
  const r = await realFetch3(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
ctx.nodeCertFile = 'vless-ws-2.json';
el('#ncbody input[name="ncCert"]:checked').value = 'other.example.com';
await ctx.submitNodeCertBind();
assert(lastCertBody && JSON.parse(lastCertBody).action === 'bind' && JSON.parse(lastCertBody).domain === 'other.example.com', '确认绑定发 bind 与选中的证书域名');
assert(lastCertBody && JSON.parse(lastCertBody).file === 'vless-ws-2.json', '确认绑定带入站文件');
// 注意：submitNodeCertBind 成功后会在后台不 await 地刷新入站面板（openNodeSheet），
// 这个 wrapper 要一直留着（不能马上恢复成基础桩，否则后台那次 detail 请求会抛未捕获异常）；
// 后面的测试块都会自己再包一层 fetch，不受影响。
// （不恢复 ctx.fetch = realFetch3）

// ---- 添加入站（三项组合：协议 × 传输 × 安全）----
const comboRows = [];
function comboRow(p, t, s, kind, cert, extra = {}) {
  comboRows.push({ protocol: p, transport: t, security: s, kind, cert, needs_sni: !!extra.sni, needs_hs: !!extra.hs, note: extra.note || '' });
}
comboRow('vless', 'tcp', 'none', 'vless-tcp', 'none');
comboRow('vless', 'tcp', 'tls', 'vless-tcp-tls', 'self');
comboRow('vless', 'tcp', 'reality', 'vless-reality', 'none', { sni: true });
comboRow('vless', 'ws', 'none', 'vless-ws', 'none');
comboRow('vless', 'ws', 'tls', 'vless-ws', 'domain');
comboRow('vless', 'http', 'none', 'vless-http', 'none');
comboRow('vless', 'http', 'tls', 'vless-http-tls', 'domain');
comboRow('vless', 'http', 'reality', 'http-reality', 'none', { sni: true });
comboRow('vless', 'grpc', 'none', 'vless-grpc', 'none');
comboRow('vless', 'grpc', 'tls', 'vless-grpc-tls', 'domain');
comboRow('vless', 'grpc', 'reality', 'grpc-reality', 'none', { sni: true });
comboRow('vless', 'quic', 'tls', 'vless-quic-tls', 'domain');
comboRow('vless', 'xhttp', 'none', 'vless-xhttp', 'none');
comboRow('vless', 'xhttp', 'tls', 'vless-xhttp', 'domain');
comboRow('vless', 'xhttp', 'reality', 'xhttp-reality', 'none', { sni: true });
comboRow('vless', 'xhttp-udp', 'tls', 'xhttp-udp-tls', 'domain');
comboRow('vmess', 'tcp', 'none', 'vmess-tcp', 'none');
comboRow('vmess', 'tcp', 'tls', 'vmess-tcp-tls', 'domain');
comboRow('trojan', 'tcp', 'none', 'trojan-tcp', 'none');
comboRow('trojan', 'tcp', 'tls', 'trojan-tcp-tls', 'domain');
comboRow('trojan', 'tcp', 'reality', 'trojan-reality', 'none', { sni: true });
comboRow('trojan', 'http', 'reality', 'trojan-http-reality', 'none', { sni: true });
comboRow('trojan', 'grpc', 'reality', 'trojan-grpc-reality', 'none', { sni: true });
comboRow('trojan', 'xhttp', 'reality', 'trojan-xhttp-reality', 'none', { sni: true });
comboRow('trojan', 'ws', 'tls', 'trojan-ws', 'domain');
comboRow('hysteria2', 'native', 'tls', 'hysteria2', 'self');
comboRow('tuic', 'native', 'tls', 'tuic', 'self');
comboRow('anytls', 'native', 'tls', 'anytls', 'self');
comboRow('naive', 'native', 'tls', 'naiveproxy', 'domain');
comboRow('socks5', 'native', 'none', 'socks5', 'none');
comboRow('http', 'native', 'none', 'http-proxy', 'none');
comboRow('http', 'native', 'tls', 'http-proxy', 'domain');
comboRow('mixed', 'native', 'none', 'mixed', 'none');
comboRow('mixed', 'native', 'tls', 'mixed', 'domain');
for (const m of ['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305', 'none']) comboRow('shadowsocks', 'native', m, 'shadowsocks', 'none');
for (const v of ['v1', 'v2', 'v3']) comboRow('shadowtls', 'native', v, 'shadowtls', 'none', { hs: true });
for (const m of ['default', 'unshaped', 'unsafe-raw']) comboRow('snell', 'native', m, 'snell', 'none');
comboRow('wireguard', 'native', 'none', 'wireguard', 'none');
ctx.nodesState.combos = {
  protocols: [
    { id: 'vless', label: 'VLESS' }, { id: 'vmess', label: 'VMess' }, { id: 'trojan', label: 'Trojan' },
    { id: 'shadowsocks', label: 'Shadowsocks' }, { id: 'hysteria2', label: 'Hysteria2' }, { id: 'tuic', label: 'TUIC' },
    { id: 'anytls', label: 'AnyTLS' }, { id: 'naive', label: 'NaiveProxy' }, { id: 'socks5', label: 'SOCKS5' },
    { id: 'http', label: 'HTTP 代理' }, { id: 'mixed', label: 'Mixed' },
    { id: 'shadowtls', label: 'ShadowTLS' }, { id: 'snell', label: 'Snell' }, { id: 'wireguard', label: 'WireGuard' },
  ],
  combos: comboRows,
  transport_labels: { tcp: 'TCP', ws: 'WebSocket', http: 'HTTP', grpc: 'gRPC', quic: 'QUIC', httpupgrade: 'HTTPUpgrade', xhttp: 'XHTTP', 'xhttp-udp': 'XHTTP (UDP)', native: '原生' },
  security_labels: { none: '无', tls: 'TLS', reality: 'Reality', 'aes-128-gcm': 'aes-128-gcm', 'aes-256-gcm': 'aes-256-gcm', 'chacha20-ietf-poly1305': 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305': 'xchacha20-ietf-poly1305', '2022-blake3-aes-128-gcm': '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm': '2022-blake3-aes-256-gcm', v1: 'v1', v2: 'v2', v3: 'v3', default: '默认', 'unshaped': '无塑形', 'unsafe-raw': '原始' },
  transport_order: ['tcp', 'ws', 'http', 'grpc', 'quic', 'httpupgrade', 'xhttp', 'xhttp-udp', 'native'],
};
// 打开添加入站：协议下拉列出全部协议
// （openNodeCreate 会先确认当前 VPS 的入站已读回，是 async 的，等它）
ctx.srvData.nodes = ctx.srvCur; ctx.srvData.selfsteal = ctx.srvCur;
await ctx.openNodeCreate();
assert(el('#ncProto').innerHTML.includes('VLESS') && el('#ncProto').innerHTML.includes('TUIC') && el('#ncProto').innerHTML.includes('Shadowsocks'), '添加入站协议下拉列出全部协议');
// VLESS：三部分都可选；QUIC 只有 TLS
el('#ncProto').value = 'vless';
ctx.updateComboProto();
assert(!el('#ncTransportSec').hidden, 'VLESS 有传输选择');
assert(el('#ncTransport').innerHTML.includes('WebSocket') && el('#ncTransport').innerHTML.includes('QUIC') && el('#ncTransport').innerHTML.includes('XHTTP') && !el('#ncTransport').innerHTML.includes('原生'), 'VLESS 传输下拉只列合法选项');
el('#ncTransport').value = 'quic';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('TLS') && !el('#ncSecurity').innerHTML.includes('Reality') && !el('#ncSecurity').innerHTML.includes('>无<'), 'QUIC 只有 TLS 一档');
el('#ncTransport').value = 'tcp';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('Reality'), 'VLESS + TCP 有 Reality');
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(!el('#ncTLSWrap').hidden && !el('#ncDomainWrap').hidden, 'VLESS + TLS 显示证书域名');
assert(el('#ncDomainLabel').textContent === '证书', 'VLESS + TCP + TLS 支持自签证书，证书下拉标题是证书');
assert(el('#ncDomain').innerHTML.includes('node.example.com') && el('#ncDomain').innerHTML.includes('自签证书（自动生成）'), 'VLESS 选 TLS 时证书列表含自签证书与域名/IP 证书');
// v1.7.27：流控只在 VLESS + TCP + TLS/Reality、没开加密时出现；Reality 默认 vision，TLS 默认无
assert(!el('#ncFlowWrap').hidden && el('#ncFlow').value === '', 'VLESS TCP+TLS 显示流控，默认无');
el('#ncSecurity').value = 'reality';
ctx.updateComboFields();
assert(!el('#ncFlowWrap').hidden && el('#ncFlow').value === 'xtls-rprx-vision', 'VLESS TCP+Reality 显示流控，默认 vision');
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === undefined, 'Reality 默认 vision 不传 flow（老被控兼容）'); }
el('#ncFlow').value = '';
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === 'none', 'Reality 选无传 none'); }
el('#ncEnc').checked = true;
ctx.syncNcFlow();
assert(el('#ncFlowWrap').hidden, '开 VLESS 加密隐藏流控');
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === undefined, '加密时不传 flow'); }
// v1.7.28：内核支持 Vision + 加密（vision_enc）时，加密也显示流控，默认无，选 vision 才传
ctx.nodesState.vision_enc = true;
ctx.syncNcFlow();
assert(!el('#ncFlowWrap').hidden && el('#ncFlow').value === '', '内核支持时开加密显示流控，默认无');
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === undefined, '加密默认无不传 flow'); }
el('#ncFlow').value = 'xtls-rprx-vision';
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === 'xtls-rprx-vision', '加密 + 选 vision 传 vision'); }
el('#ncEnc').checked = false;
ctx.syncNcFlow();
assert(el('#ncFlow').value === 'xtls-rprx-vision', '关加密后 Reality 回到默认 vision');
ctx.nodesState.vision_enc = false;
el('#ncTransport').value = 'ws';
ctx.updateComboTransport();
assert(el('#ncFlowWrap').hidden, 'VLESS WS 不显示流控');
{ const b = {}; ctx.ncFlowBody(b); assert(b.flow === undefined, 'WS 不传 flow'); }
el('#ncTransport').value = 'tcp';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(el('#ncFlow').value === '', '切回 TLS 流控回到默认无');
// TUIC：传输部分不可选，安全没有 Reality；创建时能选证书（默认自签，也能选域名/IP 证书）
el('#ncProto').value = 'tuic';
ctx.updateComboProto();
assert(el('#ncTransportSec').hidden, 'TUIC 没有传输选择（第二部分隐藏）');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('TLS') && !el('#ncSecurity').innerHTML.includes('Reality'), 'TUIC 安全部分没有 Reality');
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(!el('#ncDomainWrap').hidden, 'TUIC 选 TLS 时显示证书选择');
assert(el('#ncDomain').innerHTML.includes('自签证书（自动生成）'), 'TUIC 证书下拉第一项是自签证书');
assert(el('#ncDomain').innerHTML.includes('node.example.com'), 'TUIC 证书下拉也能选域名证书');
assert(el('#ncDomainLabel').textContent === '证书', 'TUIC 证书下拉标题是证书');
// Hysteria2 同样：无传输、无 Reality
el('#ncProto').value = 'hysteria2';
ctx.updateComboProto();
assert(el('#ncTransportSec').hidden, 'Hysteria2 没有传输选择');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
assert(!el('#ncSecurity').innerHTML.includes('Reality'), 'Hysteria2 安全部分没有 Reality');
// Reality：只给 TCP，伪装域名框出现、不显示证书
el('#ncProto').value = 'trojan';
ctx.updateComboProto();
el('#ncTransport').value = 'tcp';
ctx.updateComboTransport();
el('#ncSecurity').value = 'reality';
ctx.updateComboFields();
assert(!el('#ncSNIWrap').hidden && el('#ncTLSWrap').hidden, 'Reality 显示伪装域名、不显示证书');
// Shadowsocks：第三部分是加密方法
el('#ncProto').value = 'shadowsocks';
ctx.updateComboProto();
assert(el('#ncTransportSec').hidden, 'Shadowsocks 没有传输选择');
assert(el('#ncSecurityTitle').textContent === '加密方法', 'Shadowsocks 第三部分标题是加密方法');
// 注意：测试桩里 select 的 value 不会随 innerHTML 重置（真浏览器会），
// 所以这里按浏览器行为手动把传输切到第一个选项再刷新安全下拉。
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('aes-256-gcm') && el('#ncSecurity').innerHTML.includes('2022-blake3-aes-256-gcm'), 'Shadowsocks 第三部分列加密方法');
// ShadowTLS：第三部分是版本，握手域名框出现
el('#ncProto').value = 'shadowtls';
ctx.updateComboProto();
assert(el('#ncSecurityTitle').textContent === '版本', 'ShadowTLS 第三部分标题是版本');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'v3';
ctx.updateComboFields();
assert(!el('#ncHSWrap').hidden, 'ShadowTLS 显示握手域名');
// v1.5.18：Snell 第三部分是模式；VLESS + HTTP/gRPC/XHTTP 有 Reality
el('#ncProto').value = 'snell';
ctx.updateComboProto();
assert(el('#ncSecurityTitle').textContent === '模式', 'Snell 第三部分标题是模式');
assert(el('#ncTransportSec').hidden, 'Snell 没有传输选择');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('默认') && el('#ncSecurity').innerHTML.includes('无塑形') && el('#ncSecurity').innerHTML.includes('原始'), 'Snell 第三部分列三种模式');
assert(el('#ncWGWrap').hidden, '非 WireGuard 不显示 MTU 区');
// WireGuard：无传输选择，显示 MTU 区与不支持说明
el('#ncProto').value = 'wireguard';
ctx.updateComboProto();
assert(el('#ncTransportSec').hidden, 'WireGuard 没有传输选择');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'none';
ctx.updateComboFields();
assert(!el('#ncWGWrap').hidden, 'WireGuard 显示 MTU 区');
assert(fs.readFileSync('web.go', 'utf8').includes('限速、流量统计、到量停用都不支持'), 'WireGuard 区注明限速等不支持');
el('#ncProto').value = 'vless';
ctx.updateComboProto();
el('#ncTransport').value = 'http';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('Reality'), 'VLESS + HTTP 有 Reality');
el('#ncSecurity').value = 'reality';
ctx.updateComboFields();
assert(!el('#ncSNIWrap').hidden && el('#ncTLSWrap').hidden, 'VLESS + HTTP + Reality 显示伪装域名、不显示证书');
// v1.5.19：组合提示已删掉，不再显示“仅 sing-box 客户端支持”那句
el('#ncTransport').value = 'xhttp';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('Reality'), 'VLESS + XHTTP 有 Reality');

// ---- v1.5.19：自签证书域名输入框 + VLESS 加密复选框进提交体 ----
// TUIC 选自签证书时出现域名输入框，默认 www.bing.com，可以改
el('#ncProto').value = 'tuic';
ctx.updateComboProto();
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
el('#ncDomain').value = '';
ctx.syncNcSelfDomain();
assert(el('#ncSelfDomainWrap').hidden === false, 'TUIC 选自签证书时显示自签证书域名输入框');
assert(el('#ncSelfDomain').value === 'www.bing.com', '自签证书域名默认 www.bing.com');
el('#ncSelfDomain').value = 'my.example.com';
// 选了域名证书就不显示自签域名输入框
el('#ncDomain').value = 'node.example.com';
ctx.syncNcSelfDomain();
assert(el('#ncSelfDomainWrap').hidden === true, 'TUIC 选了域名证书时不显示自签域名输入框');
el('#ncDomain').value = '';
ctx.syncNcSelfDomain();
// VLESS 加密复选框：只有 VLESS 协议下显示，勾选进提交体
let lastCreateBody = null;
const realFetch4 = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/nodes/create' && opts && opts.body) {
    lastCreateBody = JSON.parse(opts.body);
    return { ok: true, status: 200, json: async () => ({ node: { tag: 'vless-ws-1' } }) };
  }
  const r = await realFetch4(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
el('#ncProto').value = 'vless';
ctx.updateComboProto();
assert(el('#ncEncWrap').hidden === false, '选 VLESS 时显示开启 VLESS 加密复选框');
el('#ncEnc').checked = true;
el('#ncTransport').value = 'ws';
ctx.updateComboTransport();
el('#ncSecurity').value = 'none';
ctx.updateComboFields();
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.enc === true, '勾选 VLESS 加密时提交体带 enc:true');
el('#ncProto').value = 'vmess';
ctx.updateComboProto();
assert(el('#ncEncWrap').hidden === true, '选 VMess 时不显示 VLESS 加密复选框');
// TUIC 自签域名进提交体
el('#ncProto').value = 'tuic';
ctx.updateComboProto();
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
el('#ncDomain').value = '';
ctx.syncNcSelfDomain();
assert(el('#ncSelfDomain').value === 'my.example.com', '改过的自签域名保留，不被默认覆盖');
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.self_domain === 'my.example.com', '自签域名进提交体');
assert(lastCreateBody && lastCreateBody.domain === '', '选自签时证书域名为空');
// v1.7.41：勾偷自己时隐藏 Reality 伪装域名 / 自定义域名两项且不提交，取消勾选又显示
el('#ncProto').value = 'vless';
ctx.updateComboProto();
el('#ncEnc').checked = false;
el('#ncTransport').value = 'tcp';
ctx.updateComboTransport();
el('#ncSecurity').value = 'reality';
ctx.updateComboFields();
assert(!el('#ncSNIWrap').hidden && !el('#ncSNIFields').hidden, '没勾偷自己时显示伪装域名两项');
el('#ncSNICustom').value = 'www.custom.com';
el('#ncSNI').value = 'www.iij.ad.jp';
el('#ncSelfSteal').checked = true;
el('#ncSelfSteal').onchange();
assert(el('#ncSNIFields').hidden && !el('#ncSelfStealWrap').hidden, '勾偷自己隐藏伪装域名两项、显示偷自己选项');
el('#ncSSDomain').value = 'node.example.com';
el('#ncSSService').value = 'speedtest';
lastCreateBody = null;
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.self_steal === true && lastCreateBody.sni === ''
  && !JSON.stringify(lastCreateBody).includes('www.custom.com') && !JSON.stringify(lastCreateBody).includes('www.iij.ad.jp')
  && lastCreateBody.domain === 'node.example.com', '偷自己提交体不带隐藏的伪装域名');
el('#ncSelfSteal').checked = false;
el('#ncSelfSteal').onchange();
assert(!el('#ncSNIFields').hidden && el('#ncSelfStealWrap').hidden, '取消偷自己恢复伪装域名两项');
lastCreateBody = null;
await el('#ncGo').onclick();
assert(lastCreateBody && !lastCreateBody.self_steal && lastCreateBody.sni === 'www.custom.com', '取消偷自己后照常提交自定义域名');
el('#ncSNICustom').value = '';
// v1.5.39：Hysteria2 添加时可开端口跳跃与混淆
el('#ncProto').value = 'hysteria2';
ctx.updateComboProto();
assert(el('#ncHy2Wrap').hidden === false, '选 Hysteria2 时显示跳跃 / 混淆');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
el('#ncHop').checked = true;
el('#ncHop').onchange();
assert(el('#ncHopRange').hidden === false, '勾端口跳跃后显示区间');
el('#ncHopMin').value = '30000'; el('#ncHopMax').value = '30200';
el('#ncObfs').value = 'salamander';
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.hop_min === 30000 && lastCreateBody.hop_max === 30200 && lastCreateBody.obfs === 'salamander', 'hy2 跳跃区间与混淆进提交体');
assert(lastCreateBody && !('masquerade' in lastCreateBody), 'hy2 masquerade 默认关，提交体不带 masquerade');
assert(!('server_min' in lastCreateBody), 'hy2 salamander 提交体不带包长');
// 新建选 Gecko 立即随机两组，提交体带两组包长
el('#ncPktServerMin').value = '1'; el('#ncPktServerMax').value = '2';
el('#ncPktClientMin').value = '3'; el('#ncPktClientMax').value = '4';
el('#ncObfs').value = 'gecko';
el('#ncObfs').onchange();
{
  const inRange = (lo, hi) => hi >= 1000 && hi <= 1250 && lo >= 300 && lo <= hi - 250;
  assert(el('#ncPktBox').hidden === false &&
    inRange(Number(el('#ncPktServerMin').value), Number(el('#ncPktServerMax').value)) &&
    inRange(Number(el('#ncPktClientMin').value), Number(el('#ncPktClientMax').value)),
    '新建选 Gecko 立即随机两组包长');
  await el('#ncGo').onclick();
  assert(lastCreateBody && lastCreateBody.obfs === 'gecko' &&
    inRange(lastCreateBody.server_min, lastCreateBody.server_max) &&
    inRange(lastCreateBody.client_min, lastCreateBody.client_max),
    '新建 Gecko 提交体带服务端/客户端两组包长');
}
lastCreateBody = null;
el('#ncHopMax').value = '29000';
await el('#ncGo').onclick();
assert(lastCreateBody === null, '结束端口不大于起始端口时不提交');
el('#ncHop').checked = false;
el('#ncObfs').value = '';
el('#ncProto').value = 'vless';
ctx.updateComboProto();
assert(el('#ncHy2Wrap').hidden === true, '非 Hysteria2 不显示跳跃 / 混淆');
// v1.7.11：HTTP / Mixed 协议可选，安全 none/TLS 两档，无传输选择
for (const proto of ['http', 'mixed']) {
  el('#ncProto').value = proto;
  ctx.updateComboProto();
  assert(el('#ncTransportSec').hidden, proto + ' 没有传输选择');
  el('#ncTransport').value = 'native';
  ctx.updateComboTransport();
  assert(el('#ncSecurity').innerHTML.includes('>无<') && el('#ncSecurity').innerHTML.includes('TLS') && !el('#ncSecurity').innerHTML.includes('Reality'), proto + ' 安全只有无 / TLS');
  assert(el('#ncTuicWrap').hidden && el('#ncFallbackWrap').hidden && el('#ncFlowWrap').hidden, proto + ' 不显示 TUIC/Trojan/VLESS 专属区');
}
el('#ncProto').value = 'http';
ctx.updateComboProto();
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(!el('#ncDomainWrap').hidden && !el('#ncDomain').innerHTML.includes('自签'), 'HTTP 代理选 TLS 时只给域名证书、没有自签');
// Trojan + Reality 三传输可选 + fallback 进提交体
el('#ncProto').value = 'trojan';
ctx.updateComboProto();
assert(el('#ncFallbackWrap').hidden === false, '选 Trojan 时显示 fallback 区');
for (const tr of ['http', 'grpc', 'xhttp']) {
  el('#ncTransport').value = tr;
  ctx.updateComboTransport();
  assert(el('#ncSecurity').innerHTML.includes('Reality'), 'Trojan + ' + tr + ' 有 Reality');
}
el('#ncTransport').value = 'http';
ctx.updateComboTransport();
el('#ncSecurity').value = 'reality';
ctx.updateComboFields();
el('#ncFallbackServer').value = '127.0.0.1';
el('#ncFallbackPort').value = '8080';
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.protocol === 'trojan' && lastCreateBody.transport === 'http' && lastCreateBody.security === 'reality', 'Trojan HTTP Reality 组合进提交体');
assert(lastCreateBody.fallback_server === '127.0.0.1' && lastCreateBody.fallback_port === 8080, 'Trojan fallback 进提交体');
el('#ncFallbackPort').value = '';
lastCreateBody = null;
await el('#ncGo').onclick();
assert(lastCreateBody === null, 'Trojan fallback 只填一半时不提交');
el('#ncFallbackServer').value = '';
// SS 新方法可选
el('#ncProto').value = 'shadowsocks';
ctx.updateComboProto();
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
assert(el('#ncSecurity').innerHTML.includes('aes-192-gcm') && el('#ncSecurity').innerHTML.includes('2022-blake3-chacha20-poly1305') && el('#ncSecurity').innerHTML.includes('value="none"'), 'Shadowsocks 方法含 none / aes-192-gcm / 2022-chacha');
// TUIC 拥塞进提交体
el('#ncProto').value = 'tuic';
ctx.updateComboProto();
assert(el('#ncTuicWrap').hidden === false, '选 TUIC 时显示拥塞控制');
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
el('#ncDomain').value = '';
el('#ncCongestion').value = 'cubic';
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.congestion === 'cubic', 'TUIC 拥塞控制进提交体');
// HY2 新参数进提交体
el('#ncProto').value = 'hysteria2';
ctx.updateComboProto();
el('#ncTransport').value = 'native';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
el('#ncDomain').value = '';
el('#ncMasqOn').checked = true;
el('#ncMasqType').value = '';
el('#ncMasqURL').value = 'https://example.org';
el('#ncBBRProfile').value = 'aggressive';
el('#ncUpMbps').value = '50';
el('#ncDownMbps').value = '100';
el('#ncIgnoreClientBW').checked = true;
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.masquerade && lastCreateBody.masquerade.type === '' &&
  lastCreateBody.masquerade.url === 'https://example.org' && lastCreateBody.bbr_profile === 'aggressive' &&
  lastCreateBody.up_mbps === 50 && lastCreateBody.down_mbps === 100 && lastCreateBody.ignore_client_bw === true, 'HY2 新参数进提交体');
el('#ncIgnoreClientBW').checked = false;
// VLESS flow 只在 TCP+TLS/Reality（未开加密）显示并进提交体
el('#ncEnc').checked = false;
el('#ncProto').value = 'vless';
ctx.updateComboProto();
el('#ncTransport').value = 'tcp';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(el('#ncFlowWrap').hidden === false, 'VLESS TCP+TLS 显示 flow');
el('#ncDomain').value = 'node.example.com';
el('#ncFlow').value = 'xtls-rprx-vision';
await el('#ncGo').onclick();
assert(lastCreateBody && lastCreateBody.flow === 'xtls-rprx-vision', 'VLESS flow 进提交体');
el('#ncTransport').value = 'ws';
ctx.updateComboTransport();
el('#ncSecurity').value = 'tls';
ctx.updateComboFields();
assert(el('#ncFlowWrap').hidden === true, 'VLESS WS 不显示 flow');
el('#ncFlow').value = '';
// 管理弹窗保存走 /api/nodes/options
const savedNodesState = ctx.nodesState;
let lastOptionsBody = null;
const realFetchOpts = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/nodes/options' && opts && opts.body) {
    lastOptionsBody = JSON.parse(opts.body);
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  }
  if (String(url).startsWith('api/nodes/detail')) {
    return { ok: true, status: 200, json: async () => ({ node: tuicNode, config: '{}' }) };
  }
  if (url === 'api/nodes') {
    return { ok: true, status: 200, json: async () => ({ nodes: [tuicNode], kinds: [], reality_sites: [], cert_domains: [], quick: [], combos: savedNodesState.combos }) };
  }
  return { ok: true, status: 200, json: async () => ({}) };
};
ctx.nodeCur = tuicNode;
ctx.bindNodeSheet(tuicNode);
el('#nCongestion').value = 'new_reno';
await el('#nCongestionSave').onclick();
assert(lastOptionsBody && lastOptionsBody.file === 'tuic-1.json' && lastOptionsBody.congestion === 'new_reno', 'TUIC 拥塞保存请求发到 /api/nodes/options');
await new Promise(r => setTimeout(r, 0));
ctx.fetch = realFetchOpts;
ctx.nodesState = savedNodesState;
ctx.fetch = realFetch4;

// ---- v1.5.19：深色下拉 ----
// 按钮文案取当前选中项；点按钮打开深色菜单；点选项改值并收起菜单
const fakeSel = {tagName: 'SELECT', value: 'b', disabled: false,
  options: [
    {value: 'a', textContent: '选项A', selected: false, disabled: false},
    {value: 'b', textContent: '选项B', selected: true, disabled: false},
  ],
  parentNode: {insertBefore: function(){}},
  classList: {add: function(){}},
};
ctx.dselEnhance(fakeSel);
assert(fakeSel._dselBtn && fakeSel._dselTxt.textContent === '选项B', '深色下拉按钮显示当前选中项');
fakeSel._dselBtn.onclick();
assert(ctx.dselMenu && ctx.dselMenu.children.length === 2, '点下拉按钮打开深色菜单、列出全部选项');
ctx.dselMenu.children[0].onclick();
assert(fakeSel.value === 'a', '点菜单选项改 select 的值');
assert(ctx.dselMenu === null, '选完收起菜单');
// 删除入站的确认框用 compact 版
const cfP = ctx.confirmBox('删？', true);
assert(el('#confirmbox').classList.contains('compact'), '删除入站的确认框用 compact 小尺寸');
ctx.cfDone(false);
await cfP;
assert(!el('#confirmbox').classList.contains('compact'), '确认完 compact 标记清除');

// ---- 用户卡片 ----
ctx.subsState = { subs: [{
  name: 'alice', uuid: 'u-1', path: '/abc', sub_url: 'https://sub.example.com/abc',
  protocols: ['vless-reality-1'], links: ['vless://a@1:2#x'], has_sub: true, has_nginx: true,
  traffic_used: 1024 * 1024 * 100, limit_bytes: 1024 * 1024 * 1024, limit_on: true, speed_text: '10 MB/s',
}], nodes: [] };
ctx.renderSubs();
const subsHTML = el('#subs').innerHTML;
assert(subsHTML.includes('alice') && subsHTML.includes('sub.example.com/abc'), '用户卡片显示订阅地址');
assert(subsHTML.includes('vless-reality-1'), '用户卡片显示协议');
assert(subsHTML.includes('10 MB/s'), '用户卡片显示限速');

// ---- v1.5.24：ShadowTLS JSON 订阅 ----
// 挂在 ShadowTLS 节点上的用户多一行 JSON 订阅地址 + 说明；没挂的不显示。
ctx.subsState = { subs: [{
  name: 'alice', uuid: 'u-1', path: '/abc', sub_url: 'https://sub.example.com/abc',
  protocols: ['shadowtls-1'], links: ['shadowtls://pw@1:2#x'], has_sub: true, has_nginx: true,
  traffic_used: 0, limit_bytes: 0, limit_on: false, speed_text: '',
  has_shadowtls: true, sub_json_url: 'https://sub.example.com/abc-json',
}, {
  name: 'bob', uuid: 'u-2', path: '/def', sub_url: 'https://sub.example.com/def',
  protocols: ['vless-ws-1'], links: [], has_sub: true, has_nginx: true,
  traffic_used: 0, limit_bytes: 0, limit_on: false, speed_text: '',
}], nodes: [] };
ctx.renderSubs();
const subsHTML2 = el('#subs').innerHTML;
assert(subsHTML2.includes('JSON 订阅（ShadowTLS / WireGuard）：https://sub.example.com/abc-json'), '挂 ShadowTLS 的用户卡片显示 JSON 订阅地址');
assert(subsHTML2.includes('单条 shadowtls:// 链接连上也走不通'), '用户卡片注明单条 shadowtls 链接走不通');
assert((subsHTML2.match(/abc-json/g) || []).length === 1, '没挂 ShadowTLS 的用户不显示 JSON 订阅（bob 的卡片里没有 -json 地址）');
assert(!subsHTML2.includes('def-json'), '没挂 ShadowTLS 的用户不显示 JSON 订阅地址');
// 用户管理弹窗里也有 JSON 订阅行。
ctx.openSubMgr('alice');
assert(!el('#smJSONURL').hidden && el('#smJSONURL').textContent.includes('https://sub.example.com/abc-json'), '用户管理弹窗显示 JSON 订阅地址');
assert(!el('#smJSONHint').hidden, '用户管理弹窗显示 JSON 订阅说明');
ctx.openSubMgr('bob');
assert(el('#smJSONURL').hidden && el('#smJSONHint').hidden, '没挂 ShadowTLS 的用户管理弹窗不显示 JSON 订阅');
// ---- 用户详情弹窗重做：分组卡片 + 节点/限制信息 + 复制/二维码入口 ----
ctx.openSubMgr('alice');
assert(el('#smNodes').innerHTML.includes('shadowtls-1') && el('#smNodes').innerHTML.includes('条节点链接'), '用户详情节点区列挂载入站与链接条数');
assert(el('#smLimits').innerHTML.includes('已用') && el('#smLimits').innerHTML.includes('smkv'), '用户详情限制区按行显示流量用量');
assert(el('#smLimitActs').innerHTML.includes('data-ulimit="alice"'), '用户详情限制区有限速/流量入口');
assert(!el('#smJSONActs').hidden, '有 JSON 订阅时显示复制/二维码按钮');
assert(el('#smURL').textContent === 'https://sub.example.com/abc', '用户详情显示完整订阅地址');
assert(el('#smDomain').textContent.includes('sub.example.com'), '用户详情显示订阅主站域名');
ctx.openSubMgr('bob');
assert(el('#smJSONActs').hidden && el('#smJSONWrap').hidden, '没 JSON 订阅时隐藏 JSON 复制/二维码按钮');
{
  const webGo = fs.readFileSync('web.go', 'utf8');
  const sm = webGo.slice(webGo.indexOf('id="submgr"'), webGo.indexOf('id="subsitebox"'));
  const ss = webGo.slice(webGo.indexOf('id="subsitebox"'), webGo.indexOf('id="subadd"'));
  assert((sm.match(/class="fgrp"/g) || []).length === 4, '用户详情弹窗订阅/节点/限制/操作四张分组卡');
  for (const a of ['copy','qr','links','rebuild','uuid','path','delete'])
    assert(sm.includes('data-smact="' + a + '"'), '用户详情保留入口 ' + a);
  assert(sm.includes('id="smDomainBtn"') && sm.includes('id="smDomain"'), '用户详情有修改订阅域名入口与当前域名显示');
  assert(sm.includes('smactions') && sm.includes('smfoot'), '用户详情用规整按钮网格与对称底栏');
  for (const id of ['ssCert','ssPrefixRow','ssPrefix','ssPort','ssGo','ssCancel','ssHint'])
    assert(ss.includes('id="' + id + '"'), '修改订阅域名弹窗含 ' + id);
  const css = fs.readFileSync('web/admin.css', 'utf8');
  assert(css.includes('#submgr .sheet{') && css.includes('height:auto;max-height:86vh'), '用户详情弹窗高度随内容不铺满');
  assert(css.includes('#submgr .sheet .body>.fgrp{border:1px solid') && css.includes('border-radius:10px'), '用户详情分组卡片样式');
  assert(css.includes('#submgr .smfoot{border-radius:0 0 10px 10px}') && css.includes('#submgr .smfoot .danger{'), '用户详情底栏保留弹窗圆角与删除危险色');
  assert(css.includes('.modal:not(#srvbox)') && !css.includes(':not(#submgr)'), '用户详情底栏并入全站非 VPS 等宽大按钮规则（不再单独特例）');
  assert(css.includes('#subsitebox.modal{'), '修改订阅域名弹窗在手机端居中');
  // 行为：打开修改订阅域名弹窗，默认选中当前域名证书，提交到 /api/nginx/subsite 并刷新状态
  const savedInfra = ctx.infraState;
  ctx.infraState = { status: {}, sub_domain: 'sub.example.com', sub_port: '443', sites: [], certs: [
    {domain: 'sub.example.com', self_signed: false},
    {domain: '*.wild.example.com', self_signed: false, dns_names: ['*.wild.example.com']},
  ], zones: [], cf: {}, cfCreds: {creds: []} };
  let ssBody = null;
  const realFetchSS = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nginx/subsite' && opts && opts.body) {
      ssBody = JSON.parse(opts.body);
      return {ok: true, status: 200, json: async () => ({sub_domain: 'cesu.110026.xyz', sub_port: '443', sub_ready: true})};
    }
    if (url === 'api/subs') return {ok: true, status: 200, json: async () => ({subs: ctx.subsState.subs, nodes: [], sub_ready: true})};
    if (url === 'api/nginx/status') return {ok: true, status: 200, json: async () => ({status: {}, sub_domain: 'cesu.110026.xyz', sub_port: '443'})};
    if (url === 'api/nginx/sites') return {ok: true, status: 200, json: async () => ({sites: []})};
    if (url === 'api/certs') return {ok: true, status: 200, json: async () => ({certs: ctx.infraState.certs})};
    if (url === 'api/cf') return {ok: true, status: 200, json: async () => ({})};
    if (url === 'api/cf/creds') return {ok: true, status: 200, json: async () => ({creds: []})};
    return {ok: true, status: 200, json: async () => ({})};
  };
  ctx.openSubMgr('alice');
  await el('#smDomainBtn').onclick();
  assert(el('#subsitebox').classList.contains('open'), '点修改订阅域名打开弹窗');
  assert(el('#ssCert').value === 'sub.example.com', '修改订阅域名默认选中当前域名证书');
  el('#ssCert').value = 'sub.example.com';
  el('#ssPort').value = '443';
  await el('#ssGo').onclick();
  assert(ssBody && ssBody.cert === 'sub.example.com' && ssBody.prefix === '' && ssBody.port === 443, '修改订阅域名提交到 /api/nginx/subsite');
  assert(!el('#subsitebox').classList.contains('open'), '保存成功后关闭修改订阅域名弹窗');
  assert(ctx.infraState.sub_domain === 'cesu.110026.xyz', '修改订阅域名后更新本地订阅主站状态');
  ctx.fetch = realFetchSS;
  ctx.infraState = savedInfra;
}

// ---- Nginx / 证书 / CF ----
ctx.infraState = {
  status: { installed: true, active: true, test_ok: true, version: 'nginx/1.24', conf_count: 2 },
  sub_domain: 'sub.example.com', sub_port: '443',
  sites: [{ name: 'app.conf', listen: ['443 ssl'], server_names: ['app.example.com'], proxy_pass: ['http://127.0.0.1:9393'], protected: false, user_site: false }],
  certs: [{ domain: 'node.example.com', cert_path: '/root/cert/node.example.com/fullchain.pem', key_path: '/k.pem', not_after: '2027-01-01 00:00', days: 400, self_signed: false, issuer: 'R3', used_by: ['入站 hysteria2-1.json'], renewable: true, auto_renew: 'on' },
    { domain: 'ye.example.com', cert_path: '/root/cert/ye.example.com/fullchain.pem', key_path: '/k3.pem', not_after: '2027-01-01 00:00', days: 300, self_signed: false, issuer: 'YE2', used_by: [], renewable: true, auto_renew: 'off' },
    { domain: 'old.example.com', cert_path: '/root/cert/old.example.com/fullchain.pem', key_path: '/k2.pem', not_after: '2026-01-01 00:00', days: -10, self_signed: false, issuer: 'Some CA', used_by: [], renewable: false, renew_tip: '无法判断签发方式', auto_renew: 'na' }],
  zones: [{ name: 'example.com' }],
  cf: { configured: true, valid: true, hint: 'Token abcd…wxyz', kind: 'token', zones: [{ name: 'example.com' }], tunnels: [] },
  // v1.5.14：凭证掩码只来自命名凭证（/api/cf/creds），不再有全局行兜底
  cfCreds: { creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }], defaults: {} },
};
ctx.renderNginx();
ctx.renderCerts();
ctx.renderCF();
assert(el('#ngxstatus').innerHTML.includes('nginx -t 通过'), 'nginx 状态徽章');
assert(el('#ngxsites').innerHTML.includes('app.example.com'), '站点列表显示域名');
assert(el('#certs').innerHTML.includes('剩 400 天'), '证书天数');
assert(el('#certs').innerHTML.includes('hysteria2-1.json'), '证书使用方');
const certHTML = el('#certs').innerHTML;
assert(certHTML.indexOf('data-cact="renew"') !== -1 && certHTML.indexOf('data-cact="renew"') < certHTML.indexOf('data-cact="path"'), '续期按钮在复制路径之前');
assert(certHTML.includes('disabled') && certHTML.includes('无法判断签发方式'), '无法续期的证书按钮置灰并说明原因');
assert(certHTML.includes('ye.example.com') && (certHTML.match(/disabled/g) || []).length === 1, 'YE2 中间证书的续期按钮可用（只有无法判断的那张置灰）');
assert(certHTML.includes('自动续期：已开启'), '证书卡片显示自动续期已开启');
assert(certHTML.includes('自动续期：未开启'), '证书卡片显示自动续期未开启');
assert(certHTML.includes('自动续期：不适用'), '证书卡片显示自动续期不适用');
// v1.5.15：域名单独占一行，三标签在域名下一行、同一行容器里
assert(certHTML.includes('<div class="top"><span class="name">node.example.com</span></div>'), '证书域名单独占一行');
{
  const ctStart = certHTML.indexOf('certtags');
  assert(ctStart !== -1, '证书卡片有三标签行');
  const ctRow = certHTML.slice(ctStart, certHTML.indexOf('</div>', ctStart));
  assert(ctRow.includes('剩 400 天') && ctRow.includes('CA 签发') && ctRow.includes('自动续期：已开启'), '证书三标签在同一行里');
  assert(certHTML.indexOf('certtags') < certHTML.indexOf('到期 2027-01-01'), '三标签行在域名下一行、到期时间之前');
}
assert(el('#cfbox').innerHTML.includes('Token abcd'), 'CF 凭证提示（脱敏）');

// ---- v1.7.73：证书列表收进 #certmgr 弹窗，Nginx 栏「测试配置」左边新增「证书」按钮 ----
{
  const webGoCert = fs.readFileSync('web.go', 'utf8');
  const infraStart = webGoCert.indexOf('<section class="pane" id="pane-infra">');
  const infraEnd = webGoCert.indexOf('</section>', infraStart);
  const infraHTML = webGoCert.slice(infraStart, infraEnd);
  const certBtnPos = infraHTML.indexOf('id="certMgrOpen"');
  const ngxTestPos = infraHTML.indexOf('id="ngxTest"');
  const ngxReloadPos = infraHTML.indexOf('id="ngxReload"');
  const ngxNewPos = infraHTML.indexOf('id="ngxNew"');
  assert(infraStart !== -1 && certBtnPos !== -1 && infraHTML.includes('<button id="certMgrOpen">证书</button>'),
    '#pane-infra 的 Nginx 栏有「证书」按钮 #certMgrOpen');
  assert(certBtnPos < ngxTestPos && ngxTestPos < ngxReloadPos && ngxReloadPos < ngxNewPos,
    '按钮顺序：证书（#certMgrOpen）紧挨在测试配置（#ngxTest）左边，随后重载、反代站点');
  // v1.7.74：Nginx 栏去掉数量 #ngxcount、反代站点取消 primary 常亮
  assert(!infraHTML.includes('ngxcount'), 'Nginx 栏已移除数量 #ngxcount');
  assert(infraHTML.includes('<button id="ngxNew">反代站点</button>') &&
    !/class="primary"[^>]*id="ngxNew"/.test(infraHTML) && !/id="ngxNew"[^>]*class="primary"/.test(infraHTML),
    '「反代站点」#ngxNew 改为普通按钮，不含 class="primary" 常亮');
  const adminJsSrc = fs.readFileSync('web/admin.js', 'utf8');
  assert(!adminJsSrc.includes('ngxcount'), 'web/admin.js 不再引用已移除的 #ngxcount（不会因空指针报错）');
  assert(!infraHTML.includes('id="certs"') && !infraHTML.includes('id="certNew"') && !infraHTML.includes('<h2>证书</h2>'),
    '#pane-infra 主体不再直接平铺证书标题栏与 #certs/#certNew');
  assert(infraHTML.includes('id="ngxstatus"') && infraHTML.includes('id="ngxsites"') && infraHTML.includes('id="cfbox"') &&
    !infraHTML.includes('id="certcount"'), '#pane-infra 只保留 Nginx 与 Cloudflare 两块');

  const mgrStart = webGoCert.indexOf('<div class="modal" id="certmgr">');
  const mgrEnd = webGoCert.indexOf('<div class="modal" id="certnew">');
  assert(mgrStart !== -1 && mgrEnd > mgrStart, '有证书管理弹窗 #certmgr');
  const mgrHTML = webGoCert.slice(mgrStart, mgrEnd);
  assert(mgrHTML.includes('<div class="sheet">') && mgrHTML.includes('<div class="head">') && mgrHTML.includes('<div class="body">'),
    '#certmgr 与其它手机弹窗同构：.sheet / .head / .body');
  assert(mgrHTML.includes('<h2>证书</h2>') && mgrHTML.includes('<span class="count" id="certcount"></span>') &&
    mgrHTML.includes('data-close="certmgr"'), '#certmgr 头部有「证书」标题、数量 #certcount 与关闭图标');
  assert(mgrHTML.includes('<div id="certs"></div>'), '证书列表 #certs 在 #certmgr 弹窗内');
  assert(mgrHTML.includes('class="primary" id="certNew">申请证书</button>'), '「申请证书」#certNew 在 #certmgr 弹窗底栏内');
  assert(mgrHTML.includes('<div class="foot">') && mgrHTML.includes('<button data-close="certmgr">关闭</button>'),
    '#certmgr 底栏有「关闭」与「申请证书」两个等宽按钮');
  const certNewPos = webGoCert.indexOf('<div class="modal" id="certnew">');
  const certRenewPos = webGoCert.indexOf('<div class="modal" id="certrenew">');
  assert(mgrStart < certNewPos && certNewPos < certRenewPos,
    '#certnew / #certrenew 在 DOM 中排在 #certmgr 之后（openModal 追加到 body 末尾时同样后画、层级在上）');

  const certCss = fs.readFileSync('web/admin.css', 'utf8');
  assert(certCss.includes('#certmgr.modal{padding:20px;align-items:center;justify-content:center}') &&
    certCss.includes('#certmgr .sheet{width:min(520px,calc(100vw - 32px));height:auto;max-height:86vh;max-height:86svh;min-height:0;border-radius:10px;border:1px solid var(--line)}') &&
    certCss.includes('#certmgr .sheet .body{flex:1 1 auto;min-height:0;overflow-y:auto'),
    '#certmgr 与 WARP 管理弹窗同款：居中圆角卡片、高度随内容、内容多时 .body 内部滚动不漏底');
  assert(certCss.includes('#certmgr.modal{padding:10px}') &&
    certCss.includes('#certmgr .sheet{width:100%;max-height:92vh;max-height:92svh;border-radius:12px}'),
    '#certmgr 手机端居中不铺满整屏（左右留 10px、最高 92svh）');
  // v1.7.74：Nginx 栏标题 + 4 个按钮桌面与手机端都保持单行 flex 布局、不换行
  assert(certCss.includes('#pane-infra>.ngxbar{flex-wrap:nowrap;align-items:center}') &&
    !certCss.includes('#pane-infra>.ngxbar{display:grid'),
    'Nginx 栏取消两列网格，桌面与手机端均为单行 flex 布局（flex-wrap:nowrap）');
  assert(certCss.includes('@media (max-width:640px){\n  #pane-infra>.ngxbar{gap:5px}\n  #pane-infra>.ngxbar>.spacer{display:none}\n  #pane-infra>.ngxbar>h2{flex:none;font-size:11px}') &&
    !certCss.includes('#pane-infra>.ngxbar>#ngxcount'),
    '手机窄屏 Nginx 栏紧凑单行：隐藏 spacer、缩小字号/间距');
  // v1.8.9：证书 / 测试配置 / 重载 / 反代站点 固定一行、四个同尺寸（与反代站点一样）
  const ngxBtnsStart = infraHTML.indexOf('<div class="ngxbtns">');
  const ngxBtnsHTML = infraHTML.slice(ngxBtnsStart, infraHTML.indexOf('</div>', ngxBtnsStart));
  assert(ngxBtnsStart !== -1 && ['certMgrOpen', 'ngxTest', 'ngxReload', 'ngxNew'].every(id => ngxBtnsHTML.includes('id="' + id + '"')) &&
    (ngxBtnsHTML.match(/<button /g) || []).length === 4 && !/<button [^>]*class=/.test(ngxBtnsHTML),
    'Nginx 栏 4 个按钮同在 .ngxbtns 一组里，都是普通按钮无单独样式类');
  assert(certCss.includes('#pane-infra>.ngxbar>.ngxbtns{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));') &&
    certCss.includes('#pane-infra>.ngxbar>.ngxbtns>button{min-width:0;justify-content:center;text-align:center;white-space:nowrap'),
    '4 个按钮四等分网格：固定一行、等宽、不换行');
  assert(certCss.includes('  #pane-infra>.ngxbar>.ngxbtns>button{min-height:32px;padding:5px 4px;font-size:11.5px}') &&
    !certCss.includes('#pane-infra>.ngxbar>button{') && !/#(certMgrOpen|ngxTest|ngxReload|ngxNew)\b[^{]*\{/.test(certCss),
    '手机窄屏 4 个按钮同高同 padding 同字号，没有针对单个按钮的尺寸规则');
  const certFootSel = '.modal:not(#srvbox):not(#srvadd):not(#srvedit):not(#srvrev):not(#sshbox):not(#sshedit):not(#termpick):not(#fwmgr):not(#fwkeys):not(#fwf2b):not(#fmbox):not(#fmedit):not(#unlockbox)';
  assert(!certFootSel.includes(':not(#certmgr)'), '#certmgr 并入全站非 VPS 等宽大按钮底栏规则');

  // 行为：点「证书」打开弹窗，列表与数量正常渲染；从弹窗里开申请/续期子弹窗时叠加在上层，关掉子弹窗回到列表
  ctx.closeModal('certmgr'); ctx.closeModal('certnew'); ctx.closeModal('certrenew');
  el('#certMgrOpen').onclick();
  assert(el('#certmgr').classList.contains('open'), '点 #certMgrOpen 打开 #certmgr 弹窗');
  assert(el('#certcount').textContent === '3 张', '#certcount 在 renderCerts() 后显示证书数量');
  assert(el('#certs').innerHTML.includes('node.example.com') && el('#certs').innerHTML.includes('剩 400 天'),
    '#certmgr 弹窗内的 #certs 正常渲染证书卡片');
  el('#certNew').onclick();
  assert(el('#certnew').classList.contains('open') && el('#certmgr').classList.contains('open'),
    '从 #certmgr 点「申请证书」打开 #certnew 且 #certmgr 留在后面不丢列表');
  const ch1 = ctx.document.body.children;
  assert(ch1.lastIndexOf(el('#certmgr')) < ch1.lastIndexOf(el('#certnew')),
    '#certnew 追加在 #certmgr 之后（同一 z-index 下画在上层）');
  ctx.closeModal('certnew');
  assert(!el('#certnew').classList.contains('open') && el('#certmgr').classList.contains('open'),
    '关闭申请证书弹窗后回到仍打开的 #certmgr 列表');
  await ctx.openRenewModal('node.example.com');
  assert(el('#certrenew').classList.contains('open') && el('#certmgr').classList.contains('open'),
    '从 #certmgr 点续期打开 #certrenew 且 #certmgr 仍在后面');
  const ch2 = ctx.document.body.children;
  assert(ch2.lastIndexOf(el('#certmgr')) < ch2.lastIndexOf(el('#certrenew')),
    '#certrenew 追加在 #certmgr 之后（画在上层）');
  ctx.closeModal('certrenew'); ctx.closeModal('certmgr');
  assert(!el('#certmgr').classList.contains('open'), '关闭证书弹窗');
}

// ---- v1.7.90：证书内置自动续期状态栏 + 续期日志（只放在弹窗里，卡片保持瘦身） ----
{
  const webGoCert2 = fs.readFileSync('web.go', 'utf8');
  const mgrStart2 = webGoCert2.indexOf('<div class="modal" id="certmgr">');
  const mgrEnd2 = webGoCert2.indexOf('<div class="modal" id="certnew">');
  const mgrHTML2 = webGoCert2.slice(mgrStart2, mgrEnd2);
  assert(mgrHTML2.includes('<div class="hintline certautobar" id="certAutoBar"></div>') &&
    mgrHTML2.indexOf('id="certAutoBar"') < mgrHTML2.indexOf('<div id="certs"></div>'),
    '#certmgr 弹窗内、证书卡片上方有紧凑的内置自动续期状态栏 #certAutoBar（不改卡片）');
  const rnStart2 = webGoCert2.indexOf('<div class="modal" id="certrenew">');
  const rnEnd2 = webGoCert2.indexOf('<div class="modal" id="nodecert">', rnStart2);
  const rnHTML2 = webGoCert2.slice(rnStart2, rnEnd2);
  assert(rnHTML2.includes('id="rnAuto"') && rnHTML2.includes('id="rnAutoToggle"') &&
    rnHTML2.includes('id="rnLogBtn"') && rnHTML2.includes('id="rnLog"'),
    '#certrenew 续期弹窗内有自动续期状态行、单证书开关与「续期日志」按钮/日志容器');
  const certCss2 = fs.readFileSync('web/admin.css', 'utf8');
  assert(certCss2.includes('#certmgr .certautobar{display:flex') && certCss2.includes('#certrenew .certlog{'),
    '自动续期状态栏与续期日志有紧凑样式');

  const prevFetch2 = ctx.fetch;
  const savedCertsResp2 = responses['api/certs'];
  const savedCfCredsResp2 = responses['api/cf/creds'];
  const v190Certs = [
    { domain: 'node.example.com', cert_path: '/k', key_path: '/k', not_after: '2027-01-01 00:00', days: 400, self_signed: false, issuer: 'R3', used_by: [], renewable: true, auto_renew: 'on', auto_renew_engine: 'builtin', last_auto_at: '2026-12-23T18:00:05+08:00', last_auto_ok: true, renew_kind: 'acme_dns_cf', renew_needs_cred: true },
    { domain: 'self.example.com', cert_path: '/k2', key_path: '/k2', not_after: '2036-01-01 00:00', days: 3000, self_signed: true, issuer: 'self.example.com', used_by: [], renewable: true, auto_renew: 'na', auto_renew_engine: 'na', renew_kind: 'self', renew_needs_cred: false },
  ];
  const v190Auto = { enabled: true, disabled_domains: [], domain_days: 30, ip_hours: 72 };
  responses['api/certs'] = { certs: v190Certs, auto_renew: v190Auto };
  responses['api/cf/creds'] = { creds: [], defaults: {} };
  ctx.infraState.certs = v190Certs;
  ctx.infraState.autoRenew = v190Auto;
  ctx.renderCerts();
  assert(el('#certAutoBar').innerHTML.includes('内置自动续期：开启（常规 &lt;30 天 / IP &lt;72 小时）') &&
    el('#certAutoBar').innerHTML.includes('id="certAutoGlobalBtn"'),
    '证书管理弹窗状态栏显示内置自动续期阈值与全局开关按钮');
  const slimCards = el('#certs').innerHTML;
  assert(slimCards.includes('自动续期：内置') && !slimCards.includes('certAutoGlobalBtn') && !slimCards.includes('data-cact="log"'),
    '证书卡片保持瘦身：内置自动续期只用单个标签如实显示，不塞日志/开关按钮');
  assert(slimCards.includes('自动续期：不适用'), '自签证书卡片仍显示不适用');
  ctx.infraState.autoRenew = { enabled: false, disabled_domains: [], domain_days: 30, ip_hours: 72 };
  ctx.renderCerts();
  assert(el('#certAutoBar').innerHTML.includes('内置自动续期：已关闭'), '全局关闭时状态栏如实显示已关闭');
  ctx.infraState.autoRenew = v190Auto;
  ctx.renderCerts();

  const posted2 = [];
  responses['api/certs/renew-log?domain=node.example.com'] = {
    domain: 'node.example.com', enabled: true,
    entries: [
      { at: '2026-12-23T18:00:05+08:00', source: 'auto', result: 'ok', cred_name: '主站', summary: '续期成功，有效期至 2027-02-21 18:00', output: 'renew ok\nline2' },
      { at: '2026-12-22T09:10:00+08:00', source: 'manual', result: 'error', cred_name: '主站', summary: 'acme.sh 续期失败: rate limit', output: 'rate limit' },
    ],
  };
  ctx.fetch = async (url, opts) => {
    if (url === 'api/certs/auto-renew' && opts && opts.method === 'POST') {
      const body = JSON.parse(opts.body); posted2.push(body);
      return { ok: true, status: 200, json: async () => ({ ok: true, enabled: body.enabled, domain: body.domain }) };
    }
    return prevFetch2(url, opts);
  };
  await ctx.openRenewModal('node.example.com');
  assert(el('#rnAuto').textContent.includes('内置自动续期：已开启') &&
    el('#rnAuto').textContent.includes('上次自动：2026-12-23 18:00:05 成功'),
    '续期弹窗显示内置自动续期状态与上次自动结果');
  assert(el('#rnAutoToggle').hidden === false && el('#rnAutoToggle').textContent === '关闭此证书自动续期',
    '续期弹窗有单证书自动续期开关');
  assert(el('#rnLog').hidden === true, '续期日志默认收起');
  await ctx.toggleCertRenewLog();
  assert(el('#rnLog').hidden === false && el('#rnLog').innerHTML.includes('自动 成功') &&
    el('#rnLog').innerHTML.includes('手动 失败'), '点「续期日志」显示自动/手动、成功/失败记录（新的在前）');
  assert(el('#rnLog').innerHTML.includes('凭证：主站') && el('#rnLog').innerHTML.includes('<details') &&
    el('#rnLog').innerHTML.includes('renew ok'), '续期日志显示凭证名字与可展开输出日志');
  const logHTMLPos = el('#rnLog').innerHTML.indexOf('自动 成功');
  assert(logHTMLPos < el('#rnLog').innerHTML.indexOf('手动 失败'), '续期日志新的在前');
  await ctx.toggleCertRenewLog();
  assert(el('#rnLog').hidden === true, '再点一次收起续期日志');
  await ctx.toggleCertAutoDomain();
  assert(posted2.some(b => b.domain === 'node.example.com' && b.enabled === false),
    '单证书开关提交 /api/certs/auto-renew（关闭该证书自动续期）');
  assert(el('#rnAutoToggle').textContent === '开启此证书自动续期', '切换后按钮文案变成开启此证书自动续期');
  await ctx.openRenewModal('self.example.com');
  assert(el('#rnAuto').textContent.includes('自签证书不参与') && el('#rnAutoToggle').hidden === true,
    '自签证书续期弹窗说明不参与自动续期且隐藏开关');
  await ctx.toggleCertAutoGlobal(el('#certAutoGlobalBtn'));
  assert(posted2.some(b => b.enabled === false && !('domain' in b)), '全局开关提交 /api/certs/auto-renew 不带 domain');
  ctx.fetch = prevFetch2;
  responses['api/certs'] = savedCertsResp2;
  responses['api/cf/creds'] = savedCfCredsResp2;
  ctx.infraState.autoRenew = { enabled: true };
  ctx.renderCerts();
}

// ---- 系统 ----
ctx.sysState = {
  overview: { version: 'v1.3.0', singbox_version: '1.14.4', public_ip: '203.0.113.9', hostname: 'vps', node_count: 2, user_count: 1, conf_count: 5, firewall: 'drop' },
  services: [{ name: 'sing-box', label: 'sing-box', installed: true, active: true, enabled: true, init: 'systemd', uptime: '1天 02小时', pid: '123' },
    { name: 'nginx', label: 'nginx', installed: true, active: true, enabled: true, init: 'systemd', uptime: '1天 02小时', pid: '456' },
    { name: 'fanout', label: 'fanout 面板', installed: true, active: true, enabled: true, init: 'systemd', uptime: '1天 02小时', pid: '789' }],
  firewall: { available: true, policy: 'drop', inbounds: [{ tag: 'vless-reality-1', port: 23456, tcp: true, udp: false, need: ['tcp'] }, { tag: 'hysteria2-1', port: 23457, tcp: false, udp: false, need: ['udp'] }],
    allowed: [{ port: 23456, tcp: true, udp: false, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'sing-box' },
      { port: 23457, tcp: false, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'cdn', detail: 'Cloudflare' }, process: 'sing-box' }],
    cdn: { ready: true, total: 100, sets: {} } },
  outbounds: [{ tag: 'wireguard-out', type: 'wireguard', note: 'WARP 换出口' }, { tag: 'direct', type: 'direct', note: '' }],
};
ctx.renderSystem();
assert(el('#sysinfo').innerHTML.includes('1.14.4'), '系统信息显示 sing-box 版本');
assert(el('#services').innerHTML.includes('运行 1天 02小时'), '服务运行时长');
// v1.5.28：系统页 cf隧道卡片紧挨在 sing-box 卡片下面（不是全部服务卡之后），
// 数据源是隧道入站：没有单元文件的也列出来；孤儿单元标“入站已删除”。
// 每条隧道行尾：启动/停止 + 重启 + 重载 + 日志；卡片底部只有一个“更新”按钮。
// v1.5.30：隧道行上不再有“运行中/已停止”标签（状态由按钮与标题行总状态标签
// 体现），名字与域名合并到同一行灰色小字里；底部按钮就叫“更新”，没有
// “查看守护日志”按钮。
// v1.5.31：灰色小字那行改成和服务卡一样的运行时间（名字与域名不再显示在
// 卡片上）；全部按钮放一行（启动/停止 + 重启 + 重载 + 日志 + 诊断 + 更新），
// 下面不再单独留一行；只有孤儿行或没有隧道时，底部才留一个“更新”按钮。
ctx.sysState.quick = [
  { unit: 'cf-quick-vmess-ws-1', kind: 'vmess-ws', number: 1, file: 'vmess-ws-1.json', exists: true, active: true, domain: 'a.trycloudflare.com', port: 8101, watchdog: true, last_fail: '', uptime: '00小时 05分', init: 'systemd', enabled: true, pid: '1135651' },
  { unit: 'cf-quick-vless-xhttp-2', kind: 'vless-xhttp', number: 2, file: 'vless-xhttp-2.json', exists: false, active: false, domain: '', port: 8101, watchdog: true, last_fail: '2026-12-06 20:11:43\n45 秒内没拿到 cf隧道域名', uptime: '', init: '', enabled: false, pid: '' },
  { unit: 'cf-quick-trojan-ws-3', kind: 'trojan-ws', number: 3, file: 'trojan-ws-3.json', exists: true, active: false, domain: '', port: 8102, watchdog: true, last_fail: '', orphan: true, uptime: '', init: 'systemd', enabled: true, pid: '' },
];
ctx.renderSystem();
const qcHTML = el('#services').innerHTML;
assert(qcHTML.includes('cf隧道'), '系统页有 cf隧道卡片');
// 卡片在 sing-box 卡片正下方、nginx 卡片上面
assert(qcHTML.indexOf('cf隧道') > qcHTML.indexOf('sing-box') && qcHTML.indexOf('cf隧道') < qcHTML.indexOf('nginx'), 'cf隧道卡片紧挨在 sing-box 卡片下面');
assert(!qcHTML.includes('vmess-ws-1 ·') && !qcHTML.includes('a.trycloudflare.com'), '隧道卡片上不再显示名字与域名（第二行是运行时间）');
// 隧道行上不再有运行/停止标签：整张 cf隧道卡片里只有一个 badge（标题行的总状态标签）
const qCardStart = qcHTML.indexOf('<span class="name">cf隧道</span>');
const qCardEnd = qcHTML.indexOf('<div class="card"', qCardStart + 1);
const qCard = qcHTML.slice(qCardStart, qCardEnd < 0 ? undefined : qCardEnd);
assert((qCard.match(/<span class="badge[^>]*>(运行中|已停止)<\/span>/g) || []).length === 1, '隧道行上不再有运行/停止标签，只有标题行一个总状态标签');
assert(qcHTML.includes('45 秒内没拿到 cf隧道域名'), '隧道卡片显示最后失败原因');
assert(qcHTML.includes('入站已删除'), '孤儿单元标入站已删除');
// 六个按钮都在同一行：行尾 启动/停止/重启/重载/日志/诊断/更新，
// 下面不再单独留一行（有正常隧道时没有 rowbtn 底栏）
assert(qcHTML.includes('data-quick="start"') && qcHTML.includes('data-quick="stop"'), '隧道卡片有启动/停止按钮');
assert(qcHTML.includes('data-quick="restart"') && qcHTML.includes('data-quick="reload"') && qcHTML.includes('data-quick="log"'), '隧道卡片有重启/重载/日志按钮');
assert((qcHTML.match(/data-qupdate="1"/g) || []).length === 2, '更新按钮在每条正常隧道行里（两条正常隧道行各一个），下面不再单独留一行');
assert(!qcHTML.includes('rowbtn'), '有正常隧道时卡片底部不再单独留一行放更新按钮');
assert(!qcHTML.includes('更新 cloudflared'), '底部按钮不再叫“更新 cloudflared”');
assert(!qcHTML.includes('查看守护日志'), '卡片上不再有查看守护日志按钮');
assert(qcHTML.includes('data-quick-file="vmess-ws-1.json"'), '隧道行带文件，点行能进管理弹窗');
// 没有单元文件的隧道入站也列在卡片里，且有启动按钮
assert(qcHTML.includes('data-quick-file="vless-xhttp-2.json"'), '没有单元文件的隧道入站也列在卡片里');
assert(!qcHTML.includes('临时隧道'), '改名后系统页无“临时隧道”残留');
// v1.5.29：卡片改成和三张服务卡一样的扁平结构——每条隧道不再套 drow 小框，
// 而是灰色小字（种类-编号 · 域名）+ 按钮行；多条之间用细分隔线隔开；
// 卡片标题行带总状态标签；每行多个诊断按钮。
// v1.5.31：灰色小字那行是运行时间，与服务卡第二行同一格式
// （运行 00小时 05分 · systemd · 开机自启 · PID …）；停了显示“已停止”。
assert(!qcHTML.includes('drow'), 'cf隧道卡片不再用带边框的 drow 小框');
assert(qcHTML.includes('<div class="sub">运行 00小时 05分 · systemd · 开机自启 · PID 1135651</div>'), '隧道卡片第二行是运行时间，与服务卡同一格式');
assert(qcHTML.includes('<div class="sub">已停止</div>'), '没有单元文件的隧道停了时第二行显示“已停止”');
assert(qcHTML.includes('<div class="sub">已停止 · systemd · 开机自启'), '有单元文件但停了时第二行显示“已停止”加 init 与开机自启');
assert(qcHTML.includes('<span class="name">cf隧道</span>'), '卡片标题是 cf隧道');
assert(qcHTML.includes('cf隧道</span><span class="badge ok">运行中</span>'), '卡片标题行带总状态标签（任一隧道在跑就是运行中）');
assert((qcHTML.match(/data-quick="diag"/g) || []).length === 2, '每条非孤儿隧道行都有诊断按钮（孤儿行没有）');
assert(qcHTML.includes('class="qitem"'), '隧道行用 qitem，多条之间用细分隔线隔开');
// 没有隧道时显示“还没有 cf 隧道”，底部按钮还在
ctx.sysState.quick = [];
ctx.renderSystem();
assert(el('#services').innerHTML.includes('还没有 cf 隧道'), '没有隧道时卡片显示还没有 cf 隧道');
assert(el('#services').innerHTML.includes('<button data-qupdate="1">更新</button>') && !el('#services').innerHTML.includes('查看守护日志'), '没有隧道时卡片底部“更新”按钮还在、没有查看守护日志');
// v1.5.29：切换成功但返回里没有新节点时，不再重新打开已被删掉的旧文件，
// 而是刷新列表、按 target + 最新编号打开新文件。
responses['api/quick/action'] = { ok: true };
const newQuickNode = { file: 'trojan-ws-3.json', kind: 'trojan-ws', number: 3, tag: 'trojan-ws-3',
  protocol: 'trojan', port: 8101, listen: '127.0.0.1', users: [{ name: 'u1', uuid: 'y' }], port_ok: { tcp: true, udp: false },
  cdn_domains: [], quick: true, quick_on: true, quick_domain: 'b.trycloudflare.com', links: [] };
responses['api/nodes'] = { nodes: [newQuickNode], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: '' };
responses['api/nodes/detail?file=trojan-ws-3.json'] = { node: newQuickNode, config: '{}' };
await ctx.quickSwitchNode('vmess-ws-1.json', 'trojan-ws');
assert(el('#nodetitle').textContent === 'trojan-ws-3', '切换回落：没带新节点时按 target+最新编号打开新文件，不打开已删的旧文件');
// v1.5.29：文件不存在（gone）时打开弹窗会关掉旧弹窗、刷新列表，只报一次人话错误。
el('#nodesheet').classList.add('open');
ctx.nodeCur = { file: 'vmess-ws-1.json', quick: true };
responses['api/nodes/detail?file=vmess-ws-1.json'] = { error: '入站 vmess-ws-1.json 不存在，可能已被删除或切换过', gone: true };
await ctx.openNodeSheet('vmess-ws-1.json');
assert(!el('#nodesheet').classList.contains('open'), '文件不存在时旧弹窗已关掉');
assert(el('#toast').textContent.includes('不存在，可能已被删除或切换过'), '文件不存在时报人话错误');
assert(!el('#toast').textContent.includes('no such file'), '人话错误里没有裸系统路径');
// v1.5.29：隧道自查渲染——逐项通过/失败写进日志框；节点弹窗 cf隧道区里
// 的诊断按钮已在 v1.5.32 去掉（诊断入口只剩系统页卡片行上的按钮），
// quickDiag 函数本身还在，卡片上的诊断走它。
assert(!ctx.nodeSheetHTML(newQuickNode, '{}').includes('nQuickDiag'), '节点弹窗 cf隧道区里诊断按钮已去掉');
ctx.nodeCur = { tag: 'vless-xhttp-2' };
responses['api/quick/diag?file=vless-xhttp-2.json'] = { ok: false, steps: [
  { name: '入站文件存在', ok: true, detail: '配置文件 vless-xhttp-2.json 正常' },
  { name: '链接与入站一致', ok: false, detail: 'uuid 对不上：链接里是 e3d19494-41db-478e-b9ae-209fc1bfa89b，入站里是 f4e3ab8e-1891-4982-884e-c957b394bc44' },
  { name: '公网域名探测', ok: true, detail: '状态码 404：边缘已响应' },
]};
await ctx.quickDiag('vless-xhttp-2.json');
assert(el('#logtitle').textContent.includes('诊断'), '诊断弹日志框显示标题');
assert(el('#logtext').value.includes('✓ 入站文件存在'), '诊断通过项打勾');
assert(el('#logtext').value.includes('✗ 链接与入站一致') && el('#logtext').value.includes('uuid 对不上'), '诊断失败项打叉并写清原因');
// v1.5.25：更新不要单独卡片，“更新”按钮放在各自的服务卡片里
// （启动 / 停止 / 重启 / 重载 / 日志 / 更新）；点按钮弹深色弹窗，
// 里面显示当前版本与最新版本，有新版才可更新，已是最新就不给更新按钮。
const svcHTML = el('#services').innerHTML;
assert((svcHTML.match(/data-svc="update"/g) || []).length === 3, '三张服务卡（sing-box / nginx / fanout）各有一个更新按钮');
// v1.5.32：fanout 卡片不出“重载”按钮（单元里没有 ExecReload，点它是假按钮，
// 会静默变成重启）；sing-box 与 nginx 卡片上仍有重载。
const reloadIdxs = [...svcHTML.matchAll(/data-svc="reload"/g)].map(m => m.index);
const fanoutIdx = svcHTML.indexOf('data-unit="fanout"');
assert(reloadIdxs.length === 2 && reloadIdxs.every(i => i < fanoutIdx), '重载按钮只在 sing-box 与 nginx 卡上，fanout 卡上没有');
assert(svcHTML.includes('data-svc="start"') && svcHTML.includes('data-svc="logs"'), '服务卡片仍有启动与日志按钮');
assert(typeof ctx.renderUpdateStatus === 'undefined' && typeof ctx.loadUpdateStatus === 'undefined', '单独更新栏已删除（无 renderUpdateStatus / loadUpdateStatus）');
// nginx 有新版：弹窗显示当前版与最新版，更新按钮亮起
responses['api/update/nginx/status'] = { done: true, stage: '没有进行中的更新' };
responses['api/update/nginx/check'] = { current: '1.22.1', latest: '1.27.4-1~bookworm', has_update: true, notes: '来源：nginx.org mainline 源（与脚本同款）', url: '' };
await ctx.openUpdateModal('nginx');
assert(el('#updtitle').textContent.includes('nginx'), '更新弹窗标题是 nginx');
assert(el('#updvers').innerHTML.includes('1.22.1') && el('#updvers').innerHTML.includes('1.27.4-1~bookworm'), 'nginx 弹窗显示当前版与最新版');
assert(el('#updnote').textContent.includes('mainline'), 'nginx 弹窗注明来源是 mainline 源');
assert(!el('#updGo').hidden && el('#updGo').textContent.includes('更新到 1.27.4-1~bookworm'), 'nginx 有新版时弹窗里有更新按钮');
assert(el('#updstatus').textContent.includes('有新版本'), 'nginx 有新版时弹窗显示有新版本');
// nginx 已是最新：不给更新按钮
responses['api/update/nginx/check'] = { current: '1.27.4', latest: '1.27.4-1~bookworm', has_update: false, notes: '来源：nginx.org mainline 源（与脚本同款）', url: '' };
await ctx.openUpdateModal('nginx');
assert(el('#updGo').hidden, 'nginx 已是最新时弹窗不给更新按钮');
assert(el('#updstatus').textContent.includes('已是最新'), 'nginx 已是最新时弹窗显示已是最新');
// fanout 有新版
responses['api/update/check'] = { current: 'v1.5.24', latest: 'v1.5.25', has_update: true, notes: '', url: '' };
await ctx.openUpdateModal('fanout');
assert(el('#updvers').innerHTML.includes('v1.5.24') && el('#updvers').innerHTML.includes('v1.5.25'), 'fanout 弹窗显示当前版与最新版');
assert(!el('#updGo').hidden && el('#updGo').textContent.includes('更新到 v1.5.25'), 'fanout 有新版时弹窗里有更新按钮');
// sing-box 有新版
responses['api/update/singbox/status'] = { done: true, stage: '没有进行中的更新' };
responses['api/update/singbox/check'] = { current: 'v1.14.7', latest: 'v1.14.8-xhttp-limiter', has_update: true, notes: '', url: '' };
await ctx.openUpdateModal('singbox');
assert(el('#updvers').innerHTML.includes('v1.14.7') && el('#updvers').innerHTML.includes('v1.14.8-xhttp-limiter'), 'sing-box 弹窗显示当前版与最新版');
assert(!el('#updGo').hidden && el('#updGo').textContent.includes('更新到 v1.14.8-xhttp-limiter'), 'sing-box 有新版时弹窗里有更新按钮');
assert(el('#updnote').textContent.includes('只升版本号'), 'sing-box 弹窗注明只升版本号');
assert(el('#updnote').textContent.includes('建议先更新面板到最新版，再更新/重装 sing-box 内核'),
  'sing-box 弹窗提示先更新面板再更新内核');
// sing-box 同版本号缺标记（同版本重打）：提示重装最新包
responses['api/update/singbox/check'] = { current: 'v1.14.11', latest: 'v1.14.11-xhttp-limiter', has_update: true, reinstall: true, notes: '', url: '' };
await ctx.openUpdateModal('singbox');
assert(!el('#updGo').hidden && el('#updGo').textContent.includes('更新到 v1.14.11-xhttp-limiter'), 'sing-box 同版本缺标记时有更新按钮');
assert(el('#updstatus').textContent.includes('同版本号有新构建'), 'sing-box 同版本缺标记时说明是新构建');
// sing-box 同版本号标记齐全：仍给重装同版本按钮
responses['api/update/singbox/check'] = { current: 'v1.14.11', latest: 'v1.14.11-xhttp-limiter', has_update: false, reinstall: true, notes: '', url: '' };
await ctx.openUpdateModal('singbox');
assert(!el('#updGo').hidden && el('#updGo').textContent.includes('重装同版本 v1.14.11-xhttp-limiter'), 'sing-box 同版本时有重装按钮');
// 点更新按钮走后台作业：先显示“正在启动更新…”
responses['api/update/nginx/apply'] = { ok: true, started: true, latest: '1.27.4-1~bookworm' };
responses['api/update/nginx/check'] = { current: '1.22.1', latest: '1.27.4-1~bookworm', has_update: true, notes: '', url: '' };
await ctx.openUpdateModal('nginx');
await el('#updGo')._onclick();
assert(el('#updstatus').textContent.includes('正在启动更新'), '点更新后弹窗显示正在启动更新');
assert(el('#firewall').innerHTML.includes('已放行端口'), '防火墙卡片改名已放行端口');
assert(el('#firewall').innerHTML.includes(':23456') && el('#firewall').innerHTML.includes('管理'), '已放行端口列出端口与管理按钮');
assert(el('#firewall').innerHTML.includes('仅 CDN'), '已放行端口显示 CDN 限制');
assert(el('#firewall').innerHTML.includes('sing-box'), '已放行端口显示监听程序');
assert(el('#fwcount').textContent.includes('2'), '已放行端口数量统计');
// v1.7.4：没开拦截（input 策略不是 drop）→ 已放行端口卡片红色「防火墙未拦截」，概览也是红色
{
  const drop = ctx.sysState.firewall.policy;
  ctx.sysState.firewall.policy = 'accept';
  ctx.sysState.overview.firewall = 'accept';
  ctx.renderSystem();
  assert(el('#firewall').innerHTML.includes('<span class="badge bad">防火墙未拦截</span>'), '未开拦截：红色「防火墙未拦截」');
  assert(!el('#firewall').innerHTML.includes('<span class="badge ok">防火墙未拦截</span>'), '未开拦截不能还是绿色');
  assert(el('#sysinfo').innerHTML.includes('<b class="bad">未拦截</b>'), '概览：防火墙未拦截用红色');
  ctx.sysState.firewall.policy = drop;
  ctx.sysState.overview.firewall = drop;
  ctx.renderSystem();
  assert(el('#firewall').innerHTML.includes('防火墙已开启'), '开了拦截仍显示防火墙已开启');
  assert(el('#sysinfo').innerHTML.includes('开启（drop）'), '概览：开了拦截显示开启（drop）');
}
// 管理弹窗
ctx.openFwManage(23457);
assert(el('#fwmtitle').textContent.includes('23457'), '管理弹窗能打开');
assert(el('#fwmbody').innerHTML.includes('保存 IP 限制'), '管理弹窗有保存按钮');
assert(el('#fwmbody').innerHTML.includes('关闭 UDP') && !el('#fwmbody').innerHTML.includes('关闭 TCP'), '管理弹窗只给已放行的协议提供关闭按钮');
// CDN IP 保存时自动同步：不再提示去脚本菜单，状态显示各厂商段数与上次同步
assert(!fs.readFileSync('web/admin.js', 'utf8').includes('脚本菜单里同步'), '界面不再提示去脚本菜单同步 CDN IP');
ctx.fwSetCDNWarn('fwm', { total: 0, vendors: {} });
assert(el('#fwmCDNWarn').textContent.includes('保存时会自动同步'), '集合为空时提示保存自动同步');
ctx.fwSetCDNWarn('fwm', { total: 100, vendors: { cloudflare: [15, 7], gcore: [40, 30], aws: [5, 3] }, last_update: '2026-12-18 10:00:00' });
assert(el('#fwmCDNWarn').textContent.includes('Cloudflare 22 段') && el('#fwmCDNWarn').textContent.includes('上次同步 2026-12-18'), 'CDN 状态显示各厂商段数与上次同步时间');
assert(ctx.fwCDNSyncText({ cdn_sync: { counts: { cloudflare: [15, 7], gcore: [978, 830], aws: [52, 37] } } }).includes('CDN IP 已同步：Cloudflare 22 段、Gcore 1808 段、AWS 89 段'), '保存 toast 带三家同步段数');
assert(ctx.fwCDNSyncText({ cdn_sync: { counts: { cloudflare: [15, 7] }, failed: { gcore: 'x' }, kept_old: { gcore: true } } }).includes('Gcore 同步失败，保留旧数据'), '部分失败 toast 说明保留旧数据');
// 放行弹窗
responses['api/firewall'] = { listening: [{ port: 8443, tcp: true, udp: true, tag: '', source: 'ss', process: 'sing-box' }, { port: 53, tcp: false, udp: true, tag: 'vless-ws-1', source: 'sing-box', process: 'sing-box' }], ss_ok: true, cdn: { ready: true, total: 100, sets: {} }, firewall: { available: true, policy: 'accept', allowed: [], cdn: { ready: true, total: 100, sets: {} } } };
await ctx.openFwAllow();
assert(el('#fwabody').innerHTML.includes(':8443'), '放行弹窗列出监听未放行端口');
assert(el('#fwabody').innerHTML.includes('sing-box'), '放行弹窗显示监听程序');
// v1.7.4：顶部「放行端口」是可点的按钮，放行设置不再堆在列表底部
assert(el('#fwatitle').textContent === '放行端口', '顶部标题是「放行端口」按钮');
assert(fs.readFileSync('web.go', 'utf8').includes('<button class="primary" id="fwatitle" data-fwaview="form"'), '放行弹窗顶部「放行端口」是可点的按钮');
assert(!el('#fwabody').innerHTML.includes('放行设置') && !el('#fwabody').innerHTML.includes('fwaPort'), '列表视图底部不再堆放行设置表单');
assert(el('#fwabody').innerHTML.includes('data-fwallow="8443"'), '列表每行有放行按钮');
assert(!el('#fwabody').innerHTML.includes('一键放行全部入站') && !el('#fwabody').innerHTML.includes('fwaSyncAll'), 'v1.7.61：放行端口列表去掉「一键放行全部入站」按钮');
assert(!fs.readFileSync('web/admin.js', 'utf8').includes('一键放行全部入站') && !fs.readFileSync('web/admin.js', 'utf8').includes('fwaSyncAll'), 'v1.7.61：admin.js 不再有一键放行全部入站按钮与点击逻辑');
// 点顶部按钮进放行设置，再点（返回列表）回列表
const fwTitleBtn = mkBtn({ fwaview: 'form' }, (sel) => sel === '[data-fwaview]' ? fwTitleBtn : null);
await fireClick(fwTitleBtn);
assert(el('#fwabody').innerHTML.includes('放行设置') && el('#fwabody').innerHTML.includes('fwaPort') && el('#fwabody').innerHTML.includes('确认放行'), '点顶部「放行端口」按钮打开放行设置');
assert(el('#fwatitle').textContent === '返回列表', '放行设置里顶部按钮变成返回列表');
// 行内「放行」填好端口/协议直接进设置
ctx.renderFwAllowView('list');
const fwRowBtn = mkBtn({ fwallow: '8443', proto: 'tcp,udp' }, (sel) => sel === '[data-fwallow]' ? fwRowBtn : null);
await fireClick(fwRowBtn);
assert(el('#fwabody').innerHTML.includes('value="8443"'), '行内「放行」带入端口');
assert(/<option value="both" selected>/.test(el('#fwabody').innerHTML), '行内「放行」带入协议');
// 放行设置里照旧能提交
const realFwFetch = ctx.fetch;
const fwPosts = [];
ctx.fetch = async (url, opts) => { if(url === 'api/firewall' && opts && opts.body) fwPosts.push(JSON.parse(opts.body)); return realFwFetch(url, opts); };
el('#fwaPort').value = '8444';
clearToast();
await el('#fwaGo').onclick();
assert(fwPosts.some(x => x.action === 'allow' && x.port === 8444), '放行设置提交仍走 /api/firewall allow');
assert(el('#toast').textContent.includes('已放行端口 8444'), '放行设置提交后提示已放行');
assert(el('#fwabody').innerHTML.includes('监听中未放行的端口'), '提交后回到端口列表');
ctx.fetch = realFwFetch;
ctx.renderOplog([{ time: '01-02 03:04', action: '添加入站', detail: 'vless-ws', ok: true }]);
assert(el('#oplog').innerHTML.includes('添加入站'), '操作日志渲染');

// ---- 站点编辑器内容 ----
ctx.infraState.zones = [{ name: 'example.com' }];
ctx.fillZoneSelect('#ciZone');
// fillZoneSelect 用的是真实 DOM，这里桩里 el 会返回同一个对象
assert(true, 'fillZoneSelect 不抛错');

// ---- 续期选凭证弹窗 + 多凭证列表 ----
ctx.renderRenewCreds('a.example.com', {
  creds: [
    { id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' },
    { id: '1111222233334444', name: '副站', kind: 'global', hint: 'Global Key a@…' },
  ],
  defaults: { 'a.example.com': 'aaaabbbbccccdddd' },
  global_configured: true, global_hint: 'Token 9abc…defg',
});
const rnHTML = el('#rnList').innerHTML;
assert(rnHTML.includes('主站') && rnHTML.includes('副站'), '续期弹窗列出所有已存凭证');
assert(rnHTML.includes('Token abcd'), '续期弹窗显示凭证掩码');
assert(!rnHTML.includes('named-token-1234567890abcdef'), '续期弹窗不出现完整凭证值');
assert(rnHTML.includes('checked'), '域名默认凭证被默认选中');
assert(!rnHTML.includes('全局凭证'), '续期弹窗不再列出全局凭证选项');
assert(!rnHTML.includes('value="global"'), '续期弹窗 radio 里不再有 global 值');
assert(el('#rnCurrent').innerHTML.includes('主站'), '续期弹窗摘要显示域名默认凭证');
assert(el('#rnChangeBtn').hidden === false, '有凭证时显示更换凭证按钮');
assert(el('#rnList').hidden === true, '续期弹窗默认只显示摘要，完整列表收起');
// 点“更换凭证”展开完整列表，再点收起
el('#rnChangeBtn').onclick();
assert(el('#rnList').hidden === false, '点更换凭证展开完整列表');
assert(el('#rnChangeBtn').textContent.includes('收起'), '展开后按钮变成收起');
el('#rnChangeBtn').onclick();
assert(el('#rnList').hidden === true, '再点更换凭证收起列表');
// 空凭证时直接展开新增表单，不再显示“还没有任何凭证”之类的提示
ctx.renderRenewCreds('b.example.com', { creds: [], defaults: {}, global_configured: false });
assert(!el('#rnList').innerHTML.includes('还没有任何凭证'), '续期弹窗不再显示“还没有任何凭证”');
assert(el('#rnAdd').hidden === false, '没有任何凭证时续期弹窗直接展开新增表单');
assert(el('#rnChangeBtn').hidden === true, '没有任何凭证时不显示更换凭证按钮');
assert(el('#rnCurrent').innerHTML.includes('未选择默认凭证'), '没有任何凭证时摘要显示未选择默认凭证');
// v1.5.24：有凭证、但该域名没有已存默认时，不自动选第一个凭证，摘要也不写“当前默认”
ctx.renderRenewCreds('c.example.com', {
  creds: [
    { id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' },
    { id: '1111222233334444', name: '副站', kind: 'global', hint: 'Global Key a@…' },
  ],
  defaults: {},
  global_configured: false,
});
assert(!el('#rnList').innerHTML.includes('checked'), '无已存默认时不自动选中任何凭证');
assert(el('#rnCurrent').innerHTML.includes('未选择默认凭证'), '无已存默认时摘要显示未选择默认凭证');
assert(!el('#rnCurrent').innerHTML.includes('当前默认'), '无已存默认时摘要不写“当前默认”');
// 有已存默认的域名仍预选它，摘要标“当前默认”
ctx.renderRenewCreds('a.example.com', {
  creds: [
    { id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' },
    { id: '1111222233334444', name: '副站', kind: 'global', hint: 'Global Key a@…' },
  ],
  defaults: { 'a.example.com': 'aaaabbbbccccdddd' },
  global_configured: false,
});
assert(el('#rnCurrent').innerHTML.includes('当前默认'), '有已存默认时摘要标“当前默认”');
// 用户明确选了一个非默认凭证，摘要标“已选凭证”并说明续期后成为默认
vm.runInContext('rnSelectedId = "1111222233334444"; renderRnCurrent();', ctx);
assert(el('#rnCurrent').innerHTML.includes('已选凭证'), '新选非默认凭证时摘要标“已选凭证”');
assert(el('#rnCurrent').innerHTML.includes('续期成功后将成为该域名的默认凭证'), '新选凭证时摘要说明续期后成为默认');
assert(!el('#rnCurrent').innerHTML.includes('当前默认：'), '新选凭证时摘要不写“当前默认”');
// 凭证设置统一成一个“设置凭证”区：只一个添加凭证入口，每行有修改与删除
ctx.infraState.cfCreds = { creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }], defaults: {}, global_configured: true, global_kind: 'token', global_hint: 'Token 9abc…defg' };
ctx.renderCF();
const cfHTML = el('#cfbox').innerHTML;
assert(cfHTML.includes('设置凭证'), '凭证设置统一成一个设置凭证区');
assert(!cfHTML.includes('多凭证'), '不再有单独的多凭证卡');
assert((cfHTML.match(/添加凭证/g) || []).length === 1, '整个凭证区只有一个添加凭证入口');
assert(cfHTML.includes('主站'), '凭证设置里列出命名凭证');
assert(!cfHTML.includes('全局凭证'), '凭证设置里不再有全局凭证行');
assert(!cfHTML.includes('设为全局'), '凭证设置里不再有设为全局文案');
assert(cfHTML.includes('>修改<') && cfHTML.includes('>删除<'), '每行凭证有修改与删除按钮');
// 静态检查：添加凭证弹窗已删掉设为全局选项，续期弹窗有更换凭证按钮与摘要行
const webGo = fs.readFileSync('web.go', 'utf8');
assert(!webGo.includes('id="cfEdit"'), '已删掉单独的设置凭证按钮');
assert(!webGo.includes('id="cfcred"'), '已删掉旧的全局凭证弹窗');
assert(!webGo.includes('id="ccnGlobal"'), '添加凭证弹窗已删掉设为全局凭证选项');
assert(webGo.includes('id="rnChangeBtn"'), '续期弹窗有更换凭证按钮');
assert(webGo.includes('id="rnCurrent"'), '续期弹窗有当前默认凭证摘要行');
assert(webGo.includes('id="nodecert"'), '有节点证书选择弹窗');
assert(webGo.includes('value="self">自签证书'), '申请证书有自签证书模式');
assert(webGo.includes('id="ciSelfWrap"'), '申请证书自签模式有域名输入');
assert(webGo.includes('id="ncDomainLabel"'), '添加入站证书下拉有标题 id');
assert(!webGo.includes('ncSelfCertNote'), '添加入站不再有单独的自签提示（改成证书下拉里的选项）');
assert(webGo.includes('id="ciName"'), '申请证书保存凭证时有名字输入');
const adminSrc = fs.readFileSync('web/admin.js', 'utf8');
// v1.5.32：系统页顶栏（系统 / fanout 版本 / 刷新）整个去掉——版本号在统计卡
// 里已有，页面 15 秒轮询自动刷新，手动刷新按钮多余。
assert(!webGo.includes('id="sysver"') && !webGo.includes('id="sysRefresh"'), '系统页顶栏已去掉（无 sysver / sysRefresh）');
assert(!adminSrc.includes("$('#sysver')") && !adminSrc.includes("$('#sysRefresh')"), 'admin.js 里 sysver / sysRefresh 的引用已删干净');
assert(!adminSrc.includes("'/api/cf/cred'"), '申请证书保存凭证不再调已废弃的全局凭证接口');
assert(adminSrc.includes("postJSON('/api/cf/creds', save)"), '申请证书保存凭证走命名凭证接口');
// 凭证「修改」做成了编辑弹窗（添加 / 修改双模式，可改名 + 改令牌，留空保持原令牌）
assert(webGo.includes('id="ccnEditTip"') && webGo.includes('留空则保持原令牌不变'), '凭证弹窗有编辑模式提示（留空则保持原令牌不变）');
assert(adminSrc.includes('function openCredEdit') && adminSrc.includes("action: editing ? 'update' : 'add'"), 'admin.js 有修改凭证模式并走 action=update');
assert(!adminSrc.includes('function renameCred'), '旧的只改名 prompt 弹窗已由编辑弹窗取代');

// ---- v1.7.37：触屏点按后按钮不残留悬停边框/背景（全局，静态检查 app.css + admin.css） ----
{
  const strip = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '');
  const bad = [];
  for (const f of ['web/app.css', 'web/admin.css']) {
    const t = strip(fs.readFileSync(f, 'utf8'));
    // 逐个规则扫描，记录外层 @media 条件
    const stack = []; let buf = '';
    for (const ch of t) {
      if (ch === '{') { stack.push(buf.trim()); buf = ''; }
      else if (ch === '}') { stack.pop(); buf = ''; }
      else if (ch === ';' && !stack.length) buf = '';
      else buf += ch;
      if (ch === '{') {
        const sel = stack[stack.length - 1];
        if (sel.startsWith('@')) continue;
        if (!sel.includes(':hover')) continue;
        const media = stack.slice(0, -1).join(' ');
        const guarded = /\(hover:\s*(hover|none)\)/.test(media);
        // 激活态（.on）带 :hover 只是为了保持选中色，不算悬停样式
        const onlyActive = sel.split(',').every(x => !x.includes(':hover') || /\.on\b/.test(x));
        if (!guarded && !onlyActive) bad.push(f + ': ' + sel);
      }
    }
  }
  assert(bad.length === 0, '所有 :hover 样式都包在 @media (hover:hover) 里，触屏点过不留边框' + (bad.length ? '：' + bad.join(' | ') : ''));
  const appCss = fs.readFileSync('web/app.css', 'utf8');
  assert(/html\{-webkit-tap-highlight-color:transparent\}/.test(appCss), '全局去掉触屏点按高亮');
  assert(appCss.includes('button:focus:not(:focus-visible)') && /button:focus-visible[^{]*\{outline:1px solid/.test(appCss),
    '按钮焦点框只给键盘（:focus-visible）');
  const admCss = fs.readFileSync('web/admin.css', 'utf8');
  assert(admCss.includes('.termkeys button.on,.termkeys button.on:hover:not(:disabled){color:#0b0e12;background:var(--accent'),
    '终端快捷栏 Ctrl/Alt 锁定态（.on）保留高亮');
}

// ---- 输入框黑底（静态检查 app.css） ----
const css = fs.readFileSync('web/app.css', 'utf8');
assert(css.includes('color-scheme: dark'), '全局样式声明 color-scheme: dark');
assert(css.includes('input[type=password]'), '输入框样式覆盖 password 类型');
assert(css.includes('input[type=number]'), '输入框样式覆盖 number 类型');
assert(css.includes('input:not([type])'), '输入框样式覆盖无 type 的 input');
const pwRule = css.slice(css.indexOf('input[type=password]'));
assert(pwRule.slice(0, pwRule.indexOf('}')).includes('background:#0e1116'), 'password 输入框黑底');
assert(css.includes('input::placeholder'), 'placeholder 有可见样式');
assert(css.includes('input:-webkit-autofill'), '自动填充不被白底覆盖');
assert(css.includes('input:disabled'), 'disabled 输入框有区分样式');

// ---- 弹窗改黑（v1.5.18）：原生 confirm 已换成面板自己的深色弹窗 ----
// <meta name="color-scheme"> 让原生 select 下拉也按深色渲染
assert(webGo.includes('name="color-scheme" content="dark"'), 'HTML 里有 color-scheme: dark 的 meta');
assert(webGo.includes('id="confirmbox"'), '有自定义确认弹窗');
assert(webGo.includes('id="cfText"') && webGo.includes('id="cfOk"') && webGo.includes('id="cfCancel"'), '确认弹窗有文案与确定/取消按钮');
assert(css.includes('#confirmbox .sheet'), '确认弹窗有独立的尺寸样式');
const cfSheetRule = css.slice(css.indexOf('#confirmbox .sheet'));
assert(cfSheetRule.slice(0, cfSheetRule.indexOf('}')).includes('420px'), '确认弹窗宽度不超过 420px');
// v1.5.19：原生 select 下拉改成面板自己的深色下拉组件（color-scheme 在部分浏览器上不生效）
assert(adminSrc.includes('dselEnhance') && adminSrc.includes('dselMenu'), '有深色下拉组件（增强 + 菜单）');
assert(css.includes('select.dsel-hidden'), '原生 select 被藏起来');
assert(css.includes('#dselMenu'), '深色下拉菜单有独立样式');
{
  const menuRule = css.slice(css.indexOf('#dselMenu'));
  assert(menuRule.slice(0, menuRule.indexOf('}')).includes('background:#12151a'), '下拉菜单是深色背景');
}
assert(css.includes('.dsel-btn'), '下拉按钮有独立样式');
{
  const btnRule = css.slice(css.indexOf('.dsel-btn{'));
  assert(btnRule.slice(0, btnRule.indexOf('}')).includes('background:#0e1116'), '下拉按钮黑底');
}
// v1.5.23：打开弹窗时同步增强下拉——以前 openModal 调的是不存在的 syncDselAll
//（函数真名是 dselSyncAll），typeof 守卫让它静默跳过，弹窗里的 select 全靠
// MutationObserver 异步补；现在调真名，名字写错就直接抛错，不再静默漏掉。
assert(typeof ctx.dselSyncAll === 'function', 'dselSyncAll 真实存在（打开弹窗时同步增强下拉）');
assert(fs.readFileSync('web/app.js', 'utf8').includes('dselSyncAll(m)'), 'openModal 调 dselSyncAll 同步增强弹窗里的 select');
// v1.5.19：删除入站的确认框 compact 版更小；链接/详情弹窗（logbox）改小
assert(css.includes('#confirmbox.compact .sheet'), '删除确认框有 compact 小尺寸样式');
{
  const compactRule = css.slice(css.indexOf('#confirmbox.compact .sheet'));
  assert(compactRule.slice(0, compactRule.indexOf('}')).includes('340px'), '删除确认框 compact 版宽度不超过 340px');
}
assert(css.includes('.tbox .sheet'), '链接 / 配置弹窗共用 .tbox 尺寸样式');
{
  const logRule = css.slice(css.indexOf('.tbox .sheet'));
  assert(logRule.slice(0, logRule.indexOf('}')).includes('480px'), '链接弹窗宽度不超过 480px');
  assert(logRule.slice(0, logRule.indexOf('}')).includes('max-height:72vh'), '链接弹窗高度受限、内容内部滚动');
}
assert(css.includes('#logbox textarea'), '链接弹窗里的文本框有独立样式');
// ---- v1.5.20：确认框不再满屏高；链接/配置弹窗居中；下拉全部显示 ----
// 根因在 web/admin.css：手机端媒体查询把所有 .sheet 强制 height:100dvh +
// .sheet .body{flex:1}，确认框被拉成满屏高、logbox 被顶到左上；这里用 ID
// 选择器把两个小对话框豁免出来（admin.css 在 app.css 之后加载，等权重也赢）
const adminCss = fs.readFileSync('web/admin.css', 'utf8');
assert(adminCss.includes('#confirmbox.modal'), '确认框在手机端恢复居中（modal 居中规则）');
{
  const m = adminCss.slice(adminCss.indexOf('#confirmbox.modal'));
  assert(m.slice(0, m.indexOf('}')).includes('align-items:center'), '确认框 modal 水平+垂直居中');
}
assert(adminCss.includes('#confirmbox .sheet .body'), '确认框 body 不再拉伸');
{
  const b = adminCss.slice(adminCss.indexOf('#confirmbox .sheet .body'));
  assert(b.slice(0, b.indexOf('}')).includes('flex:none'), '确认框 body 不 flex 拉伸，框高由内容决定（比原来矮约 75%）');
}
assert(adminCss.includes('.tbox.modal'), '链接/配置弹窗在手机端恢复居中（modal 居中规则）');
{
  const webGoT = fs.readFileSync('web.go', 'utf8');
  assert(webGoT.includes('<div class="modal tbox" id="linkbox">') && webGoT.includes('<div class="modal tbox" id="logbox">'), 'v1.7.16：入站「链接」弹窗与「配置」弹窗同一个 .tbox（手机上不再满屏）');
  assert(/\.tbox \.sheet \.body\{flex:1;min-height:0\}/.test(adminCss), '链接弹窗内容多时在框内滚动');
  const m = adminCss.slice(adminCss.indexOf('.tbox.modal'));
  assert(m.slice(0, m.indexOf('}')).includes('justify-content:center'), '链接/配置弹窗 modal 水平+垂直居中');
}
// ---- v1.5.26：三个更新弹窗改小居中，只动 updbox ----
// 跟 v1.5.20 的 confirmbox 同款豁免：手机上不再铺满整屏，恢复居中、高度由内容定
assert(adminCss.includes('#updbox.modal'), '更新弹窗在手机端恢复居中（modal 居中规则）');
{
  const m = adminCss.slice(adminCss.indexOf('#updbox.modal'));
  assert(m.slice(0, m.indexOf('}')).includes('align-items:center'), '更新弹窗 modal 水平+垂直居中');
}
assert(adminCss.includes('#updbox .sheet .body'), '更新弹窗 body 不再拉伸');
{
  const b = adminCss.slice(adminCss.indexOf('#updbox .sheet .body'));
  assert(b.slice(0, b.indexOf('}')).includes('flex:none'), '更新弹窗 body 不 flex 拉伸，框高由内容决定');
}
{
  const s = adminCss.slice(adminCss.indexOf('#updbox .sheet{'));
  assert(s.slice(0, s.indexOf('}')).includes('height:auto'), '更新弹窗高度由内容定，不再铺满');
}
// ---- v1.5.35：CF 管理的四个子弹窗也豁免手机全屏抽屉 ----
// 添加隧道 / 域名管理 / 新增或修改解析 / 新建回源规则：四个 id 共用一条合并的居中规则，
// 表单类弹窗 body 不拉伸、高度由内容定；域名管理弹窗 body 保持内部滚动。
// v1.5.36：隧道的“管理”也改成弹窗，#cfmtundetail（路由列表）与 #cfmtunroute（添加路由表单）
// 加入同一组豁免；六个 id 共用一条合并的居中规则。
assert(adminCss.includes('#cfmtunnew.modal,#cfmtundetail.modal,#cfmtunroute.modal,#cfmdnsdetail.modal,#cfmdnsform.modal,#cfmornew.modal{padding:20px'), 'CF 子弹窗在手机端恢复居中（六 id 共用一条规则）');
assert((adminCss.match(/\.modal\{padding:20px/g) || []).length === 12, '手机端豁免的弹窗是 confirmbox、logbox、updbox、CF 子弹窗组、安全验证窗、二维码弹窗 qrbox、出口导出 ovpnbox、用户详情 submgr、修改订阅域名弹窗 subsitebox、WARP 管理弹窗 warpmanage、证书管理弹窗 certmgr 与 CF Token 权限说明弹窗 cfperms');
{
  // v1.7.60：手机弹窗铺满整个视口，不再用 100svh 定高导致底部漏出底层页面
  assert(!/\.modal\{[^}]*100svh/.test(adminCss), '弹窗不再用 100svh 定高（地址栏收起时底部漏底）');
  assert(adminCss.includes('.modal{inset:0;height:auto;overscroll-behavior:contain;touch-action:pan-y}'), '手机弹窗 inset:0 铺满整个视口');
  const footSel = '.modal:not(#srvbox):not(#srvadd):not(#srvedit):not(#srvrev):not(#sshbox):not(#sshedit):not(#termpick):not(#fwmgr):not(#fwkeys):not(#fwf2b):not(#fmbox):not(#fmedit):not(#unlockbox)';
  assert(adminCss.includes(footSel + ' .sheet .foot{'), '非 VPS 弹窗统一底栏选择器排除所有 VPS 弹窗');
  for (const id of ['confirmbox', 'updbox', 'promptbox', 'qrbox', 'ovpnbox', 'certrenew', 'certmgr', 'cfmtunnew', 'cfmdnsform', 'submgr', 'subsitebox', 'nodecreate', 'settings', 'certnew', 'cfmanage', 'cfperms'])
    assert(!footSel.includes(':not(#' + id + ')'), '非 VPS 弹窗不被排除：' + id);
  for (const id of ['fwmanage', 'fwalllow', 'fwpm'])
    assert(!footSel.includes(':not(#' + id + ')'), 'v1.7.61：' + id + ' 不再按 VPS 弹窗排除，改用统一等宽大按钮底栏');
  assert(adminCss.includes('#srvbox .sheet .foot,#srvadd .sheet .foot,#srvedit .sheet .foot,#srvrev .sheet .foot,#sshbox .sheet .foot,#sshedit .sheet .foot,#termpick .sheet .foot,#fwf2b .sheet .foot{\n    position:relative;padding:10px 26px calc(10px + 2.5svh + env(safe-area-inset-bottom)) 10px}'), 'VPS 弹窗底栏保持原手机样式不变');
  assert(!adminCss.includes('#fwmanage .sheet .foot,#fwalllow .sheet .foot,#fwpm .sheet .foot'), 'v1.7.61：三个防火墙弹窗底栏不再套 VPS 手机底栏上移样式');
  assert(adminCss.includes('@media (max-width:640px){ #fwpm .sheet,#fwf2b .sheet{width:100%} }'), 'VPS 端口限制/Fail2ban 弹窗手机端铺满宽度（修右露 48px 底层页面）');
}
{
  const s = adminCss.slice(adminCss.indexOf('#cfmtunnew .sheet,'));
  assert(s.slice(0, s.indexOf('}')).includes('height:auto'), 'CF 表单类子弹窗高度由内容定，不再铺满');
}
assert(adminCss.includes('#cfmdnsdetail .sheet,#cfmtundetail .sheet{height:auto;max-height:86vh'), '域名管理与隧道管理弹窗高度上限 86vh，记录多时内部滚动');
// 下拉菜单不再限高 320px：11 个协议一次显示完，不用滑动
{
  const menuRule = css.slice(css.indexOf('#dselMenu'));
  const menuBody = menuRule.slice(0, menuRule.indexOf('}'));
  assert(!menuBody.includes('320px'), '下拉菜单不再限高 320px');
  assert(menuBody.includes('100dvh') || menuBody.includes('100vh'), '下拉菜单上限改为视口高度，选项能放下就一次显示完');
}
{
  const optRule = css.slice(css.indexOf('.dsel-opt{'));
  assert(optRule.slice(0, optRule.indexOf('}')).includes('padding:6px 10px'), '下拉选项行高收紧，11 个协议一屏放得下');
}
// 行为级：11 个选项的下拉打开后全部列出
const manySel = {tagName: 'SELECT', value: 'p0', disabled: false,
  options: Array.from({length: 11}, (_, i) => ({value: 'p' + i, textContent: '协议' + i, selected: i === 0, disabled: false})),
  parentNode: {insertBefore: function(){}},
  classList: {add: function(){}},
};
ctx.dselEnhance(manySel);
manySel._dselBtn.onclick();
assert(ctx.dselMenu && ctx.dselMenu.children.length === 11, '11 个协议的下拉打开后全部列出');
ctx.dselClose();
// 不再直接调用原生 confirm：admin.js 只剩 confirmBox 里的回退分支，app.js 一处都没有
assert((adminSrc.match(/confirm\(/g) || []).length === 1, 'admin.js 里原生 confirm 只剩 confirmBox 的回退分支');
const appSrc = fs.readFileSync('web/app.js', 'utf8');
assert(!(appSrc.match(/confirm\(/g) || []).length, 'app.js 不再调用原生 confirm');
// confirmBox 是异步的：返回 thenable（vm 沙箱里的 Promise 与宿主的不是同一个
// 构造函数，instanceof 跨 realm 会误判，所以只认 .then），调用处必须 await
assert(typeof ctx.confirmBox('测试').then === 'function', '确认弹窗返回 Promise（不再是同步的原生 confirm）');

// ---- 两句提示已删（静态检查 admin.js 与 web.go） ----
const adminJs = fs.readFileSync('web/admin.js', 'utf8');
assert(!adminJs.includes('每个凭证起个名字'), '凭证设置区已删掉“每个凭证起个名字”提示');
assert(!adminJs.includes('还没有凭证'), '凭证设置区与续期弹窗不再显示“还没有凭证”');
assert(!webGo.includes('还没有凭证'), '续期弹窗 HTML 里不再有“还没有凭证”');
// v1.5.19：添加入站的“第一部分/第二部分/第三部分”小标题与 Reality 提示都删掉
assert(!webGo.includes('第一部分') && !webGo.includes('第二部分') && !webGo.includes('第三部分'), '添加入站不再有第一/二/三部分小标题');
assert(!webGo.includes('ncComboNote'), '添加入站 HTML 里不再有组合提示元素');
assert(!adminJs.includes('ncComboNote'), '添加入站 JS 里不再写组合提示');
assert(!adminJs.includes('仅 sing-box 客户端支持'), '添加入站不再显示“仅 sing-box 客户端支持”提示');

// ---- 续期弹窗改小：居中小对话框，不占满手机屏幕 ----
assert(css.includes('#certrenew .sheet'), '续期弹窗有独立的尺寸样式');
const rnSheetRule = css.slice(css.indexOf('#certrenew .sheet'));
assert(rnSheetRule.slice(0, rnSheetRule.indexOf('}')).includes('480px'), '续期弹窗宽度不超过 480px');
assert(rnSheetRule.slice(0, rnSheetRule.indexOf('}')).includes('max-height:72vh'), '续期弹窗高度受限、内容内部滚动');
// ---- 续期弹窗居中：modal 显式居中 + sheet 用 margin:auto 双向居中 ----
assert(css.includes('#certrenew.modal'), '续期弹窗 modal 有显式居中样式');
const rnModalRule = css.slice(css.indexOf('#certrenew.modal'));
assert(rnModalRule.slice(0, rnModalRule.indexOf('}')).includes('align-items:center'), '续期弹窗 modal 垂直居中');
assert(rnModalRule.slice(0, rnModalRule.indexOf('}')).includes('justify-content:center'), '续期弹窗 modal 水平居中');
const rnSheetRules = css.split('#certrenew .sheet').slice(1);
assert(rnSheetRules.some(r => r.slice(0, r.indexOf('}')).includes('margin:auto')), '续期弹窗 sheet 有 margin:auto');
assert(rnSheetRules.some(r => r.slice(0, r.indexOf('}')).includes('display:flex')), '续期弹窗 sheet 是 flex column');

// ---- 续期改选凭证：没有全局了，选中命名凭证提交时发它的 cred_id ----
let lastRenewBody = null;
const realFetch = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/certs/renew' && opts && opts.body) lastRenewBody = opts.body;
  const r = await realFetch(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
responses['api/cf/creds'] = {
  creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }],
  defaults: { 'a.example.com': 'aaaabbbbccccdddd' },
  global_configured: true, global_hint: 'Token 9abc…defg',
};
responses['api/certs/renew'] = { cert: { not_after: '2027-01-01' } };
await ctx.openRenewModal('a.example.com');
const rnHTML2 = el('#rnList').innerHTML;
assert(!rnHTML2.includes('value="global"'), '续期弹窗不再有全局选项');
assert(rnHTML2.includes('value="aaaabbbbccccdddd" checked'), '域名默认凭证仍被默认选中');
assert(el('#rnAddBtn').hidden === false, '已有凭证时续期弹窗里也能再添加凭证');
assert(el('#rnChangeBtn').hidden === false, '已有凭证时续期弹窗里有更换凭证按钮');
assert(el('#rnCurrent').innerHTML.includes('主站'), '打开续期弹窗时摘要显示当前默认凭证');
el('#rnList input[name="rnCred"]:checked').value = 'aaaabbbbccccdddd';
// submitRenew 会先弹确认弹窗：测试里直接点“确定”放行（走真实的 confirmBox/cfDone 路径）
const renewP = ctx.submitRenew();
ctx.cfDone(true);
await renewP;
assert(lastRenewBody && JSON.parse(lastRenewBody).cred_id === 'aaaabbbbccccdddd', '选中命名凭证提交时 cred_id 发该凭证 id');
assert(lastRenewBody && JSON.parse(lastRenewBody).domain === 'a.example.com', '续期提交带域名');
ctx.fetch = realFetch;

// ---- 续期弹窗里添加的凭证，设置凭证区能立刻看到 ----
let rnStore = { creds: [], defaults: {}, global_configured: false };
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf/creds' && opts && opts.method === 'POST') {
    const body = JSON.parse(opts.body);
    rnStore = { creds: [{ id: 'newcredid12345678', name: body.name, kind: body.kind, hint: 'Token abcd…wxyz' }], defaults: {}, global_configured: false };
    return { ok: true, status: 200, json: async () => ({ cred: { id: 'newcredid12345678' } }) };
  }
  if (url === 'api/cf/creds') return { ok: true, status: 200, json: async () => rnStore };
  const r = await realFetch(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.openRenewModal('a.example.com');
assert(el('#rnAdd').hidden === false, '没有任何凭证时续期弹窗展开新增表单');
el('#rnName').value = '新凭证';
el('#rnToken').value = 'named-token-1234567890abcdef';
el('#rnKind').value = 'token';
await ctx.submitRenewAdd();
assert(el('#cfbox').innerHTML.includes('新凭证'), '续期弹窗里添加的凭证会出现在设置凭证区');
ctx.fetch = realFetch;

// ---- v1.7.62：80 端口域名证书 / IP 证书 / 自签证书续期不需要选 CF 凭证 ----
const savedCertsForRenew = ctx.infraState.certs;
const savedCfCredsForRenew = ctx.infraState.cfCreds;
const savedCfCredsRespForRenew = responses['api/cf/creds'];
ctx.infraState.certs = [
  { domain: '80.example.com', renewable: true, renew_kind: 'acme_standalone', renew_needs_cred: false, renew_needs_80: true, renew_hint: '续期会临时停用占用 80 端口的程序并临时放行防火墙 80/tcp，完成后自动恢复原服务并撤回临时规则' },
  { domain: '203.0.113.9', renewable: true, renew_kind: 'acme_standalone', renew_needs_cred: false, renew_needs_80: true, renew_hint: '续期会临时停用占用 80 端口的程序并临时放行防火墙 80/tcp，完成后自动恢复原服务并撤回临时规则' },
  { domain: 'self.example.com', renewable: true, renew_kind: 'self', renew_needs_cred: false, renew_needs_80: false, renew_hint: '重新生成一张 10 年自签证书' },
  { domain: 'cf.example.com', renewable: true, renew_kind: 'acme_dns_cf', renew_needs_cred: true, renew_needs_80: false },
];
const noCredPrevFetch = ctx.fetch;
const noCredBodies = [];
ctx.fetch = async (url, opts) => {
  if (url === 'api/certs/renew' && opts && opts.body) noCredBodies.push(JSON.parse(opts.body));
  const r = await noCredPrevFetch(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
responses['api/certs/renew'] = { error: '测试用：不触发 loadInfra' };
await ctx.openRenewModal('80.example.com');
assert(el('#rnDomain').textContent.includes('无需 Cloudflare 凭证'), '80 端口域名证书续期弹窗说明无需 CF 凭证');
assert(el('#rnDomain').textContent.includes('80 端口') && el('#rnDomain').textContent.includes('自动恢复'), '80 端口域名证书续期弹窗提示临时占用 80 端口并自动恢复');
assert(el('#rnCredBox').hidden === true, '80 端口域名证书续期弹窗隐藏凭证选择区');
assert(el('#rnGo').disabled === false, '80 端口域名证书无需选凭证即可点续期');
const renew80P = ctx.submitRenew();
ctx.cfDone(true);
await renew80P;
assert(noCredBodies.length === 1 && noCredBodies[0].domain === '80.example.com' && !('cred_id' in noCredBodies[0]), '80 端口域名证书续期提交不带 cred_id');
await ctx.openRenewModal('203.0.113.9');
assert(el('#rnDomain').textContent.includes('无需 Cloudflare 凭证') && el('#rnDomain').textContent.includes('80 端口'), 'IP 证书续期弹窗说明无需 CF 凭证并提示 80 端口');
assert(el('#rnCredBox').hidden === true, 'IP 证书续期弹窗隐藏凭证选择区');
const renewIPp = ctx.submitRenew();
ctx.cfDone(true);
await renewIPp;
assert(noCredBodies.some(b => b.domain === '203.0.113.9' && !('cred_id' in b)), 'IP 证书续期提交不带 cred_id');
await ctx.openRenewModal('self.example.com');
assert(el('#rnDomain').textContent.includes('无需 Cloudflare 凭证') && el('#rnDomain').textContent.includes('自签'), '自签证书续期弹窗说明无需 CF 凭证并重新生成');
assert(el('#rnCredBox').hidden === true, '自签证书续期弹窗隐藏凭证选择区');
// CF DNS-01 证书仍然要选凭证
responses['api/cf/creds'] = { creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }], defaults: {} };
await ctx.openRenewModal('cf.example.com');
assert(el('#rnCredBox').hidden === false, 'CF DNS 证书续期弹窗仍显示凭证选择区');
assert(!el('#rnDomain').textContent.includes('无需 Cloudflare 凭证'), 'CF DNS 证书续期弹窗不提示无需凭证');
assert(el('#rnList').innerHTML.includes('主站'), 'CF DNS 证书续期弹窗列出命名凭证');
assert(webGo.includes('id="rnCredBox"'), '续期弹窗 HTML 有凭证区容器 rnCredBox');
ctx.fetch = noCredPrevFetch;
ctx.infraState.certs = savedCertsForRenew;
ctx.infraState.cfCreds = savedCfCredsForRenew;
responses['api/cf/creds'] = savedCfCredsRespForRenew;
responses['api/certs/renew'] = { cert: { not_after: '2027-01-01' } };

// ---- 申请证书：选 IP 证书时域名相关字段隐藏，切回域名证书时恢复 ----
el('#ciAuth').value = 'ip';
el('#ciMode').value = 'sub';
ctx.syncCertMode();
assert(el('#ciDomWrap').hidden === true, '选 IP 证书时域名区（模式/域名/前缀）隐藏');
assert(el('#ciPrefixWrap').hidden === true, '选 IP 证书时子域名前缀隐藏');
assert(el('#ciIPWrap').hidden === false, '选 IP 证书时 IP 选择显示');
ctx.infraState.cf = { configured: true, valid: true, kind: 'token' };
el('#ciAuth').value = 'token';
ctx.syncCertMode();
assert(el('#ciDomWrap').hidden === true, '切回域名证书但未选凭证时域名区仍隐藏（无全局兜底）');
// 选一条命名凭证后域名区恢复显示
el('#ciCred').value = 'aaaabbbbccccdddd';
ctx.syncCertMode();
assert(el('#ciDomWrap').hidden === false, '切回域名证书并选了凭证后域名区恢复显示');
assert(el('#ciPrefixWrap').hidden === false, '切回域名证书时子域名前缀恢复显示');

// ---- 申请证书 IP 下拉：IPv4 与 IPv6 都列出 ----
ctx.nodesState.ips = ['203.0.113.9', '2001:db8::1', '2400:cb00::1'];
ctx.nodesState.public_ip = '203.0.113.9';
ctx.infraState.cf = { configured: false };
ctx.openCertIssue();
assert(el('#ciIP').innerHTML.includes('2001:db8::1'), 'IP 证书下拉列出 IPv6 地址');
assert(el('#ciIP').innerHTML.includes('2400:cb00::1'), 'IP 证书下拉列出多个 IPv6 地址');
assert(el('#ciIP').innerHTML.includes('203.0.113.9'), 'IP 证书下拉列出 IPv4 地址');
// v1.5.15：一个公网 IP 都没有时明确提示，而不是显示内网 IP 或空白
ctx.nodesState.ips = [];
ctx.nodesState.public_ip = '';
ctx.openCertIssue();
assert(el('#ciIP').innerHTML.includes('未检测到公网 IP'), '无公网 IP 时提示未检测到公网 IP');
ctx.nodesState.ips = ['203.0.113.9', '2001:db8::1', '2400:cb00::1'];
ctx.nodesState.public_ip = '203.0.113.9';
// v1.5.14：没有全局凭证兜底——有命名凭证但没选时，申请按钮置灰、凭证表单可见，必须先选一条
assert(el('#ciGo').disabled === true, '申请证书未选凭证时开始申请置灰');
assert(el('#ciCredWrap').hidden === false, '申请证书未选凭证时凭证表单可见');

// ---- 新建出口：向导里有刷新节点列表按钮；空池时打开自动重试拉取 ----
// （用包装的 fetch 控制 /api/regions 先后两次的返回：第一次空、第二次有日本）
assert(webGo.includes('id="rgRefresh"'), '新建出口向导里有刷新节点列表按钮');
const realFetch2 = ctx.fetch;
let regionCalls = 0;
const regionSets = [[], [{ code: 'JP', name: '日本', available: 3, best_speed_mbps: 50 }]];
ctx.fetch = async (url, opts) => {
  if (url === 'api/regions') {
    const set = regionSets[Math.min(regionCalls++, regionSets.length - 1)];
    return { ok: true, status: 200, json: async () => set };
  }
  if (url === 'api/refresh') return { ok: true, status: 200, json: async () => ({ count: 12 }) };
  const r = await realFetch2(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.loadWizard();
assert(el('#regions').innerHTML.includes('日本'), '空节点池时打开向导自动刷新并列出地区');
assert(el('#toast').textContent.includes('已拉取 12 个节点'), '自动刷新成功后提示拉到的节点数');
// 手动点刷新按钮：地区列表更新（序号从 1 起，这次 /api/regions 直接返回有数据的那组）
regionCalls = 1;
await ctx.refreshNodeList();
assert(el('#regions').innerHTML.includes('日本'), '点刷新节点列表后地区列表更新');
assert(el('#toast').textContent.includes('已拉取 12 个节点'), '手动刷新成功后提示节点数');
ctx.fetch = realFetch2;

// ---- 刷新失败时错误原样显示 ----
ctx.fetch = async (url, opts) => {
  if (url === 'api/refresh') return { ok: false, status: 502, json: async () => ({ error: '拉取失败：dial tcp: i/o timeout' }) };
  if (url === 'api/regions') return { ok: true, status: 200, json: async () => [] };
  const r = await realFetch2(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
await ctx.refreshNodeList();
assert(el('#toast').textContent.includes('拉取失败'), '刷新失败时错误原样显示');
ctx.fetch = realFetch2;

// ---- v1.5.23：管理弹窗先开后填 + CF 域名只在点开 CDN/隧道且有凭证时才拉 ----
// detail 故意挂起不回：弹窗必须立刻出现（加载态），全程不调 /api/cf；
// detail 回来后才填内容。
responses['api/users'] = { users: [], traffic_ready: false, speed_ready: true };
let v1523CfCalls = 0;
let v1523DetailRelease = null;
const realFetchV1523 = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf' || url === 'api/cf/zones') v1523CfCalls++;
  if (typeof url === 'string' && url.startsWith('api/nodes/detail')) {
    await new Promise(res => { v1523DetailRelease = res; });
    return { ok: true, status: 200, json: async () => ({ node: Object.assign({}, wsNode, { users: [], cert_eligible: false, port_ok: { tcp: true, udp: false } }), config: '{}' }) };
  }
  const r = await realFetchV1523(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
const sheetP = ctx.openNodeSheet('vless-ws-1.json');
assert(el('#nodesheet').classList.contains('open'), '点“管理”后弹窗立刻出现，不等请求回来');
assert(el('#nodebody').innerHTML.includes('正在读取节点信息'), '弹窗先显示加载态');
assert(v1523CfCalls === 0, '点“管理”不调 /api/cf（不再预拉 CF 域名）');
v1523DetailRelease();
await sheetP;
assert(el('#nodebody').innerHTML.includes('基本信息'), 'detail 回来后弹窗填上节点内容');
assert(v1523CfCalls === 0, '整个打开过程都不调 /api/cf');
ctx.fetch = realFetchV1523;

// 点开 CDN：有凭证时调一次 /api/cf/zones 拉域名；没凭证不发请求、显示提示。
responses['api/cf/creds'] = cdnCreds;
responses['api/cf/zones'] = { zones: [{ name: 'example.com' }, { name: 'example.org' }] };
let v1523ZoneCalls = [];
const realFetchZones = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf/zones' && opts && opts.body) v1523ZoneCalls.push(JSON.parse(opts.body));
  const r = await realFetchZones(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
el('#nCDNCred').value = 'aaaabbbbccccdddd';
el('#nCDNTok').value = ''; el('#nCDNMail').value = ''; el('#nCDNKey').value = '';
await ctx.openCDNBox(wsNode);
assert(v1523ZoneCalls.length === 1 && v1523ZoneCalls[0].cred_id === 'aaaabbbbccccdddd', '点开 CDN 且有凭证时用该凭证拉一次域名');
assert(el('#nCDNZone').innerHTML.includes('example.com'), '点开 CDN 后域名下拉填上拉到的域名');
el('#nTunCred').value = 'aaaabbbbccccdddd';
el('#nTunTok').value = ''; el('#nTunMail').value = ''; el('#nTunKey').value = '';
await ctx.openTunBox(wsNode);
assert(v1523ZoneCalls.length === 2 && v1523ZoneCalls[1].cred_id === 'aaaabbbbccccdddd', '点开隧道且有凭证时也拉一次域名');
v1523ZoneCalls = [];
ctx.infraState.zones = [];
el('#nCDNCred').value = '';
el('#nCDNTok').value = ''; el('#nCDNMail').value = ''; el('#nCDNKey').value = '';
await ctx.openCDNBox(wsNode);
assert(v1523ZoneCalls.length === 0, '点开 CDN 且无凭证时不发任何 CF 请求');
assert(el('#nCDNZone').innerHTML.includes('没有拉到域名，先配置 Cloudflare 凭证'), '无凭证时域名下拉显示提示而不是空');
ctx.fetch = realFetchZones;

// ---- v1.5.23：端口管理“关闭放行”按钮，一次关 TCP+UDP ----
// 两者都放行时有按钮
ctx.sysState.firewall.allowed = [{ port: 23456, tcp: true, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'sing-box' }];
ctx.openFwManage(23456);
assert(el('#fwmbody').innerHTML.includes('id="fwmCloseBoth"'), 'TCP 和 UDP 都放行时有关闭放行按钮');
assert(el('#fwmbody').innerHTML.includes('关闭 TCP') && el('#fwmbody').innerHTML.includes('关闭 UDP'), '两者都放行时原来的单个按钮还在');
// 只开一个协议时没有“关闭放行”按钮
ctx.sysState.firewall.allowed = [{ port: 23457, tcp: true, udp: false, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'sing-box' }];
ctx.openFwManage(23457);
assert(!el('#fwmbody').innerHTML.includes('id="fwmCloseBoth"'), '只放行一个协议时没有关闭放行按钮');
// 点“关闭放行”：一次发 proto both，关完刷新列表
ctx.sysState.firewall.allowed = [{ port: 23456, tcp: true, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'sing-box' }];
ctx.openFwManage(23456);
let v1523FwBodies = [];
const realFetchFw = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/firewall' && opts && opts.body) v1523FwBodies.push(opts.body);
  const r = await realFetchFw(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
const closeBothP = el('#fwmCloseBoth').onclick();
ctx.cfDone(true);
await closeBothP;
assert(v1523FwBodies.length === 1 && JSON.parse(v1523FwBodies[0]).action === 'close' && JSON.parse(v1523FwBodies[0]).proto === 'both' && JSON.parse(v1523FwBodies[0]).port === 23456, '点关闭放行一次发 close/both，关掉 TCP 和 UDP');
ctx.fetch = realFetchFw;

// ---- v1.5.23：改凭证名用面板自己的深色输入弹窗，不再弹原生 prompt ----
// 源码里原生 prompt 只剩 promptBox 的回退分支一处，confirm 同理
assert((adminSrc.match(/window\.prompt\(/g) || []).length === 1, '原生 prompt 只剩 promptBox 的回退分支一处');
assert((adminSrc.match(/window\.confirm\(/g) || []).length === 1, '原生 confirm 只剩 confirmBox 的回退分支一处');
// 打开输入弹窗：文案不变、默认填当前名字、是面板自己的弹窗（#promptbox 加上 open）
ctx.infraState.cfCreds = cdnCreds;
const renameP = ctx.promptBox('给凭证改个名字', '816');
assert(el('#promptbox').classList.contains('open'), '改名弹面板自己的输入弹窗');
assert(el('#pfText').textContent === '给凭证改个名字', '输入弹窗文案不变');
assert(el('#pfInput').value === '816', '输入框默认填当前名字');
// 确定：返回输入框的值
el('#pfInput').value = '新名字';
el('#pfOk').onclick();
assert((await renameP) === '新名字', '点确定返回输入的名字');
// 取消：返回 null
const cancelP = ctx.promptBox('给凭证改个名字', '816');
el('#pfCancel').onclick();
assert((await cancelP) === null, '点取消返回 null');
// 修改凭证：点修改打开 #cfcrednew 的编辑模式（标题 / 回显名字与类型 / 令牌留空并提示）
let credBodies = [];
const realFetchCred = ctx.fetch;
ctx.fetch = async (url, opts) => {
  if (url === 'api/cf/creds' && opts && opts.body) credBodies.push(JSON.parse(opts.body));
  const r = await realFetchCred(url, opts);
  return { ok: true, status: 200, json: () => r.json() };
};
responses['api/cf/creds'] = { ok: true };
responses['api/nginx/status'] = { status: {} };
responses['api/nginx/sites'] = { sites: [] };
responses['api/certs'] = { certs: [] };
responses['api/cf'] = { configured: false };
ctx.infraState.cfCreds = { creds: [{ id: 'aaaabbbbccccdddd', name: '主站', kind: 'token', hint: 'Token abcd…wxyz' }], defaults: {} };
ctx.openCredEdit('aaaabbbbccccdddd');
assert(el('#cfcrednew').classList.contains('open') && el('#ccnTitle').textContent === '修改凭证', '修改凭证打开编辑模式弹窗');
assert(el('#ccnName').value === '主站' && el('#ccnKind').value === 'token', '编辑模式回显当前名称与类型');
assert(el('#ccnToken').value === '' && el('#ccnToken').placeholder.includes('留空则保持原令牌不变'), '编辑模式令牌框留空并提示留空保持原令牌');
assert(el('#ccnEditTip').hidden === false, '编辑模式显示留空保持提示');
// 切到 Global Key：邮箱 / Key 也留空并提示留空保持
el('#ccnKind').value = 'global'; ctx.syncCredNewKind();
assert(el('#ccnGlobalWrap').hidden === false && el('#ccnTokenWrap').hidden === true, '切 Global Key 显示邮箱与 Key');
assert(el('#ccnEmail').placeholder.includes('留空则保持原邮箱不变') && el('#ccnKey').placeholder.includes('留空则保持原 Key 不变'), 'Global Key 编辑模式提示留空保持原值');
// 切回 Token，只改名不改令牌提交 → action=update 带 id，且不发送 token 字段
el('#ccnKind').value = 'token'; ctx.syncCredNewKind();
el('#ccnName').value = '主站新';
await ctx.submitCredNew();
assert(credBodies.length === 1 && credBodies[0].action === 'update' && credBodies[0].id === 'aaaabbbbccccdddd' && credBodies[0].name === '主站新' && credBodies[0].kind === 'token', '编辑提交走 action=update 并带 id');
assert(!('token' in credBodies[0]), '令牌留空时不发送 token 字段');
assert(el('#toast').textContent.includes('凭证已修改'), '修改成功有提示');
// 填新令牌提交 → 带 token；acme_synced=true 时提示同步了 acme.sh
ctx.openCredEdit('aaaabbbbccccdddd');
el('#ccnToken').value = 'new-token-1234567890abcdef';
responses['api/cf/creds'] = { ok: true, acme_synced: true };
await ctx.submitCredNew();
assert(credBodies.length === 2 && credBodies[1].action === 'update' && credBodies[1].token === 'new-token-1234567890abcdef', '编辑可提交新令牌');
assert(el('#toast').textContent.includes('已同步 acme.sh 续期令牌'), 'acme_synced 时提示同步了续期令牌');
// 添加模式仍然正常：标题添加凭证、隐藏编辑提示、走 action=add
responses['api/cf/creds'] = { ok: true };
ctx.openCredNew();
assert(el('#ccnTitle').textContent === '添加凭证' && el('#ccnEditTip').hidden === true, '添加模式标题与提示正确');
assert(el('#ccnToken').placeholder.includes('粘贴') && !el('#ccnToken').placeholder.includes('保持原令牌'), '添加模式令牌框不提示保持原令牌');
el('#ccnName').value = '副站';
el('#ccnToken').value = 'add-token-1234567890abcdef';
await ctx.submitCredNew();
assert(credBodies.length === 3 && credBodies[2].action === 'add' && !('id' in credBodies[2]) && credBodies[2].token === 'add-token-1234567890abcdef', '添加凭证仍走 action=add');
ctx.fetch = realFetchCred;
await new Promise(r => setTimeout(r, 10));

// ---- v1.5.23：原生下拉扫尾——同步增强，不只靠 observer ----
// 桩里 querySelectorAll 返回 []，这里断言“同步增强被调用、根节点对”；
// 真实 DOM 里的增强效果由 jsdom 审计（~/workspace/fanout-dsel-test/audit.cjs）覆盖。
let dselSyncRoots = [];
const realDselSyncAll = ctx.dselSyncAll;
ctx.dselSyncAll = (root) => { dselSyncRoots.push(root && root.id); return realDselSyncAll(root); };
// openModal 本身同步增强弹窗里的 select（以前调的是不存在的 syncDselAll，静默跳过）
dselSyncRoots = [];
ctx.openModal('nodesheet');
assert(dselSyncRoots.includes('nodesheet'), 'openModal 时同步增强弹窗里的 select');
// 节点面板填完后同步增强 nodebody
responses['api/nodes/detail?file=vless-ws-1.json'] = { node: Object.assign({}, wsNode, { users: [], cert_eligible: false }), config: '{}' };
dselSyncRoots = [];
await ctx.openNodeSheet('vless-ws-1.json');
assert(dselSyncRoots.includes('nodebody'), '节点面板填完后同步增强 nodebody 里的 select');
// 点“添加条件”后同步增强新插行的 select
dselSyncRoots = [];
el('#rsadd').onclick();
assert(dselSyncRoots.includes('rsets'), '点“添加条件”后同步增强新插行的 select');
// 放行弹窗填完后同步增强 fwabody
responses['api/firewall'] = { listening: [{ port: 8443, tcp: true, udp: true, tag: '', source: 'ss', process: 'sing-box' }], ss_ok: true, cdn: { ready: true, total: 100, sets: {} }, firewall: { available: true, policy: 'accept', allowed: [], cdn: { ready: true, total: 100, sets: {} } } };
dselSyncRoots = [];
await ctx.openFwAllow();
assert(dselSyncRoots.includes('fwabody'), '放行弹窗填完后同步增强 fwabody 里的 select');
ctx.dselSyncAll = realDselSyncAll;
// v1.5.29：data-cred 撞车回归——点节点弹窗“换 UUID”不再弹“这个出口不在了”。
// 根因：admin.js 节点弹窗换 UUID 与凭证框修改/删除都用 data-cred，app.js 出口
// 凭据的 document 级委托监听 closest('[data-cred]') 会把它们也当成出口按钮，
// Number('vmess-ws-user1') 是 NaN，find 永远找不到就弹假报错。修法：admin.js
// 改名（data-uuid-rotate / data-cred-act），app.js 监听只认 #list 里的出口行。
// 静态：换 UUID 按钮已改名，凭证框按钮已改名，两处都不再有 data-cred。
const rotateSheet = ctx.nodeSheetHTML(newQuickNode, '{}');
assert(rotateSheet.includes('data-uuid-rotate="u1"'), '换 UUID 按钮改用 data-uuid-rotate');
assert(!rotateSheet.includes('data-cred="'), '节点弹窗里不再有 data-cred');
ctx.infraState = { status: {}, sub_domain: '', sub_port: '', sites: [], certs: [], zones: [], cf: {}, cfCreds: { creds: [{ id: 'c1', name: 'mycred', kind: 'token', hint: '****ab' }] } };
ctx.renderCF();
const credBoxHTML = el('#cfbox').innerHTML;
assert(credBoxHTML.includes('data-cred-act="rename"') && credBoxHTML.includes('data-cred-act="del"'), '凭证框修改/删除按钮改用 data-cred-act');
assert(!credBoxHTML.includes('data-cred="'), '凭证框里不再有 data-cred');
// 行为：把记录下来的 document click 监听拿出来，喂假的点击目标逐个验证。
function mkBtn(dataset, closestFn){
  const b = { dataset, closest: closestFn };
  return b;
}
async function fireClick(target){
  for(const [t, fn] of docListeners){ if(t === 'click') await fn({target}); }
}
function clearToast(){ el('#toast').textContent = ''; }
// 出口行 SOCKS5 凭据按钮仍正常打开弹窗（没修坏正路）。
vm.runInContext(`view = {exits:[{slot:0, port:1080, country:'日本', host:'1.2.3.4', socks_user:'u1', socks_pass:'p1'}], rules:[], public_ip:'5.6.7.8'}`, ctx);
const exitBtn = mkBtn({ cred: '0' }, (sel) => sel === '[data-cred]' ? exitBtn : sel === '#list' ? {} : null);
clearToast();
await fireClick(exitBtn);
assert(el('#crtitle').textContent.includes(':1080'), '出口行凭据按钮仍打开 SOCKS5 凭据弹窗');
assert(el('#credbox').classList.contains('open'), '出口凭据弹窗已打开');
assert(!el('#toast').textContent.includes('这个出口不在了'), '出口凭据按钮不弹假报错');
// 节点弹窗换 UUID 按钮（已改名）：app.js 监听认不出它，不弹假报错。
const rotateBtn = mkBtn({ uuidRotate: 'vmess-ws-user1' }, (sel) => sel === '[data-uuid-rotate]' ? rotateBtn : null);
clearToast();
await fireClick(rotateBtn);
assert(!el('#toast').textContent.includes('这个出口不在了'), '点换 UUID 不弹“这个出口不在了”');
// 凭证框修改按钮（已改名）：同样不弹假报错。
const renameBtn = mkBtn({ credAct: 'rename', id: 'c1' }, (sel) => sel === '[data-cred-act]' ? renameBtn : null);
clearToast();
await fireClick(renameBtn);
assert(!el('#toast').textContent.includes('这个出口不在了'), '点凭证修改不弹“这个出口不在了”');
// 第二层保险：即使哪个页面又冒出 data-cred，不在 #list 里也不认。
const staleBtn = mkBtn({ cred: 'x' }, (sel) => sel === '[data-cred]' ? staleBtn : null);
clearToast();
await fireClick(staleBtn);
assert(!el('#toast').textContent.includes('这个出口不在了'), '不在 #list 里的 data-cred 不触发出口凭据逻辑');

// v1.5.34：CF 管理改成两级结构——顶层是凭证选择器 + 隧道管理 / DNS 管理 / 回源管理
// 三个按钮；隧道页有添加隧道与每隧道的管理（路由增删、删隧道）；DNS 页列域名、
// 点进域名管解析（多类型 + 小黄云 + SSL）；回源页直接列出所有规则。
const adminJs1534 = fs.readFileSync('web/admin.js', 'utf8');
{
  // v1.7.1：退出登录搬进设置弹窗；顶部只剩 VPS / CF / 设置
  const header = webGo.slice(webGo.indexOf('<header>'), webGo.indexOf('</header>'));
  const iCF = header.indexOf('id="cfBtn"');
  const iSet = header.indexOf('id="settingsBtn"');
  assert(iCF >= 0 && iCF < iSet, '顶部 CF 按钮在设置齿轮之前');
  assert(!header.includes('logoutBtn') && !header.includes('termBtn'), '顶部没有退出登录和终端按钮');
  const settingsHTML = webGo.slice(webGo.indexOf('<div class="modal" id="settings">'), webGo.indexOf('<div class="modal"', webGo.indexOf('<div class="modal" id="settings">') + 10));
  assert(settingsHTML.includes('id="logoutBtn"') && settingsHTML.includes('退出登录'), '退出登录在设置里');
  assert(settingsHTML.includes('面板访问地区') && settingsHTML.includes('id="panelRegionGrid"') && settingsHTML.includes('id="panelRegionSave"'), '设置里有面板访问地区多选与保存');
  const appJsRegion = fs.readFileSync('web/app.js', 'utf8');
  assert(appJsRegion.includes("api('/api/settings/panel-region'") && appJsRegion.includes('need_confirm') && appJsRegion.includes('loadPanelRegion()'), '面板地区保存走 panel-region 接口且处理二次确认');
  const adminJsRegion = fs.readFileSync('web/admin.js', 'utf8');
  assert(!adminJsRegion.includes('判定方式：nginx 层判定') && !adminJsRegion.includes('判定方式：防火墙判定') && adminJsRegion.includes('nginx_ports'), 'v1.10.2：端口地区弹窗不再显示判定方式提示行（nginx_ports 逻辑保留）');
  assert(webGo.includes('id="cfmanage"'), '有 Cloudflare 管理弹窗 #cfmanage');
  const cfManageHTML = webGo.slice(webGo.indexOf('<div class="modal cfmanage" id="cfmanage">'), webGo.indexOf('<div class="modal', webGo.indexOf('<div class="modal cfmanage" id="cfmanage">') + 10));
  const iCFH2 = cfManageHTML.indexOf('<h2>Cloudflare</h2>');
  const iCFHeadCred = cfManageHTML.indexOf('id="cfmHeadCred"');
  const iCFClose = cfManageHTML.indexOf('data-close="cfmanage"');
  assert(iCFH2 >= 0 && iCFH2 < iCFHeadCred && iCFHeadCred < iCFClose, 'v1.7.70：CF 凭证下拉容器在弹窗顶部栏（Cloudflare 标题与关闭按钮之间）');
  assert(!cfManageHTML.includes('class="cfcred"'), 'v1.7.70：CF 管理弹窗不再有 .cfcred 凭证卡片');
  assert(adminJs1534.includes("$('#cfBtn').onclick = openCFManage;"), 'CF 按钮绑 openCFManage');
  // v1.7.75：#cfmanage 底栏改成 80/20 两键（关闭 + 权限），并新增 CF Token 权限说明弹窗 #cfperms。
  const cfFootStart = cfManageHTML.indexOf('<div class="foot">');
  const cfFootHTML = cfFootStart >= 0 ? cfManageHTML.slice(cfFootStart, cfManageHTML.indexOf('</div>', cfFootStart)) : '';
  assert(cfFootHTML.includes('<button data-close="cfmanage">关闭</button>') && cfFootHTML.includes('<button id="cfmPerms">权限</button>'),
    'v1.7.75：#cfmanage 底栏有「关闭」与「权限」两个按钮');
  assert(cfFootHTML.indexOf('data-close="cfmanage"') < cfFootHTML.indexOf('id="cfmPerms"'),
    'v1.7.75：#cfmPerms 在关闭按钮右侧');
  assert(!cfManageHTML.includes('<span class="spacer"></span>') || cfFootStart === -1, 'v1.7.75：#cfmanage 底栏不再依赖 spacer 分隔');
  assert(adminJs1534.includes("$('#cfmPerms').onclick = () => openModal('cfperms');"), 'v1.7.75：权限按钮绑 openModal("cfperms")');
  const cfCssAll = fs.readFileSync('web/admin.css', 'utf8');
  const cfm80Sel = '.modal:not(#srvbox):not(#srvadd):not(#srvedit):not(#srvrev):not(#sshbox):not(#sshedit):not(#termpick):not(#fwmgr):not(#fwkeys):not(#fwf2b):not(#fmbox):not(#fmedit):not(#unlockbox)#cfmanage .sheet .foot>';
  assert(cfCssAll.includes(cfm80Sel + 'button{flex:1 1 0;white-space:nowrap}'),
    'v1.7.75：#cfmanage 底栏按钮用高优先级规则覆盖统一 flex:1，且不换行');
  assert(cfCssAll.includes(cfm80Sel + 'button[data-close="cfmanage"]{flex:4 1 0}'),
    'v1.7.75：#cfmanage 底栏关闭按钮占约 80%（flex:4 1 0）');
  assert(cfCssAll.includes(cfm80Sel + '#cfmPerms{flex:1 1 0}'),
    'v1.7.75：#cfmanage 底栏权限按钮占约 20%（flex:1 1 0）');
  const cfpStart = webGo.indexOf('<div class="modal cfperms" id="cfperms">');
  const cfpEnd = cfpStart >= 0 ? webGo.indexOf('<div class="modal', cfpStart + 10) : -1;
  assert(cfpStart > webGo.indexOf('<div class="modal cfmanage" id="cfmanage">') && cfpStart < webGo.indexOf('<div class="modal cfmodal" id="cfmtunnew">'),
    'v1.7.75：#cfperms DOM 排在 #cfmanage 之后、其它 CF 子弹窗之前');
  const cfpHTML = cfpStart >= 0 ? webGo.slice(cfpStart, cfpEnd) : '';
  assert(cfpHTML.includes('<h2>CF Token 权限说明</h2>') && cfpHTML.includes('data-close="cfperms"') &&
    cfpHTML.includes('<div class="foot">') && cfpHTML.includes('<button data-close="cfperms">关闭</button>'),
    'v1.7.75：#cfperms 有标题、关闭图标与底栏「关闭」按钮');
  // v1.7.89：权限说明按最新 Cloudflare 控制台路径（设置 → 用户设置 → API 凭证 → API 令牌）与最新中英文权限名补全。
  const cfpNeed = [
    '右上角头像 → 设置（Settings）→ 用户设置（User settings）→ API 凭证（API credentials）→ API 令牌（API tokens）→ 创建令牌（Create token）→ 从头开始（Start from scratch）',
    '申请 / 续期域名证书', '区域 → 区域 → 读取', 'Zone · Zone · Read',
    '区域 → DNS → 编辑', 'Zone · DNS · Edit', '_acme-challenge TXT', 'Let\'s Encrypt / ZeroSSL DNS-01',
    '区域 → SSL 和证书 → 编辑', 'Zone · SSL and Certificates · Edit', 'Origin CA', 'POST /certificates',
    'DNS 管理', '查询、新增、修改、删除解析记录',
    '区域 → 区域设置 → 编辑', 'Zone · Zone Settings · Edit', '关闭 / 灵活 / 完全 / 完全（严格）',
    '隧道管理', '账户 → Cloudflare Tunnel → 编辑', 'Account · Cloudflare Tunnel · Edit',
    '区域 → 分析 → 读取', 'Zone · Analytics · Read', '24 小时流量', 'GraphQL',
    '回源管理', '区域 → 源站规则 → 编辑', 'Zone · Origin Rules · Edit',
    '所有区域', 'All zones', '所有账户', 'All accounts', 'Edit / Write', 'Global API Key', 'cfut_',
    'Account · Account Settings · Read',
  ];
  for (const t of cfpNeed)
    assert(cfpHTML.includes(t), 'v1.7.75：#cfperms 权限说明包含「' + t + '」');
  const cfpCard = (title) => {
    const i = cfpHTML.indexOf('<h3>' + title + '</h3>');
    if (i < 0) return '';
    const j = cfpHTML.indexOf('<div class="cfcard">', i);
    const k = cfpHTML.indexOf('<div class="foot">', i);
    return cfpHTML.slice(i, j < 0 || (k >= 0 && k < j) ? k : j);
  };
  assert(cfpCard('申请 / 续期域名证书').includes('区域 → SSL 和证书 → 编辑') &&
    cfpCard('申请 / 续期域名证书').includes('Zone · SSL and Certificates · Edit') &&
    cfpCard('申请 / 续期域名证书').includes('cfperm-opt">Origin CA'),
    'v1.7.89：证书卡列出「区域 → SSL 和证书 → 编辑」（Origin CA）');
  assert(cfpCard('DNS 管理').includes('区域 → 区域设置 → 编辑') &&
    cfpCard('DNS 管理').includes('Zone · Zone Settings · Edit'),
    'v1.7.89：DNS 管理卡列出「区域 → 区域设置 → 编辑」');
  assert(cfpCard('隧道管理').includes('区域 → 分析 → 读取') &&
    cfpCard('隧道管理').includes('Zone · Analytics · Read') &&
    cfpCard('隧道管理').includes('cfperm-opt">可选'),
    'v1.7.89：隧道管理卡列出可选的「区域 → 分析 → 读取」');
  assert(cfpCard('回源管理').includes('区域 → 源站规则 → 编辑') &&
    cfpCard('回源管理').includes('Zone · Origin Rules · Edit') &&
    cfpCard('回源管理').includes('区域 → 区域设置 → 编辑'),
    'v1.7.89：回源管理卡列出「区域 → 源站规则 → 编辑」与可选的「区域 → 区域设置 → 编辑」');
  assert(!cfpHTML.includes('我的个人资料') && !cfpHTML.includes('自定义令牌') && !cfpHTML.includes('区域 → Analytics → 读取'),
    'v1.7.89：#cfperms 已移除旧控制台路径与旧权限名');
  assert(cfCssAll.includes('#cfperms.modal{padding:20px;align-items:center;justify-content:center}') &&
    cfCssAll.includes('#cfperms .sheet{width:min(560px,calc(100vw - 32px));height:auto;max-height:86vh;max-height:86svh;min-height:0;border-radius:10px;border:1px solid var(--line)}') &&
    cfCssAll.includes('#cfperms .sheet .body{flex:1 1 auto;min-height:0;overflow-y:auto'),
    'v1.7.75：#cfperms 与 #warpmanage / #certmgr 同款居中圆角卡片、内容多时 .body 内部滚动');
  assert(cfCssAll.includes('#cfperms.modal{padding:10px}') &&
    cfCssAll.includes('#cfperms .sheet{width:100%;max-height:92vh;max-height:92svh;border-radius:12px}'),
    'v1.7.75：#cfperms 手机端居中不铺满整屏（左右留 10px、最高 92svh）');
}
// 顶层：凭证选择器（移进顶部栏）+ 三个按钮，不再把 6 项全摊开。
ctx.infraState.cfCreds = { creds: [
  { id: 'c1', name: '主站', kind: 'token', hint: '****56' },
  { id: 'c2', name: '备用', kind: 'token', hint: '****02' },
] };
let cfmHTML = ctx.cfManageBoxHTML();
for (const t of ['隧道管理', 'DNS 管理', '回源管理']) {
  assert(cfmHTML.includes(t), 'CF 管理顶层有“' + t + '”按钮');
}
for (const t of ['查看隧道', '添加隧道路由', '添加 DNS 解析', '删除 DNS 解析', '新建回源规则', '删除回源规则']) {
  assert(!cfmHTML.includes(t), 'CF 管理顶层不再直接摆“' + t + '”');
}
assert(!cfmHTML.includes('id="cfmCred"'), 'v1.7.70：凭证选择器已移出 #cfmbody');
assert(cfmHTML.includes('cfnav') && !cfmHTML.includes('cfcred'), 'v1.7.70：CF 顶层直接渲染三栏导航，不再有 .cfcred 凭证卡片');
const cfmHeadHTML = ctx.cfmHeadCredHTML();
assert(cfmHeadHTML.includes('id="cfmCred"'), 'v1.7.70：CF 管理弹窗顶部栏有凭证选择器');
assert(cfmHeadHTML.includes('主站') && cfmHeadHTML.includes('备用'), '凭证选择器列出已保存的命名凭证');
assert(cfmHeadHTML.includes('Token') && cfmHeadHTML.includes('****56'), '凭证选项带类型与掩码');
{
  const cfCss = fs.readFileSync('web/admin.css', 'utf8');
  assert(cfCss.includes('.cfmcred{flex:1 1 auto;min-width:0'), 'v1.7.70：顶部凭证栏 flex 收窄可挤');
  assert(cfCss.includes('.cfmcred select{width:100%;min-width:0;max-width:100%;font-size:13px;text-overflow:ellipsis;white-space:nowrap;overflow:hidden}'), 'v1.7.70：顶部凭证下拉长名省略号、不把 × 挤出屏幕');
  assert(cfCss.includes('@media (max-width:640px){ .cfmcred select,.cfmcred .dsel-btn{font-size:13px} }'), 'v1.7.70：手机端顶部凭证下拉字号收紧');
  assert(!cfCss.includes('.cfcred{'), 'v1.7.70：移除旧 .cfcred 卡片样式');
  assert(cfCss.includes('.cfnav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr))'), 'CF 三个管理入口等宽网格');
  assert(cfCss.includes('.cfitem{border:1px solid var(--line);border-radius:10px'), 'CF 列表行用圆角卡片');
  assert(cfCss.includes('.cfkv{display:grid;grid-template-columns:auto minmax(0,1fr)'), 'CF 信息键值对对齐并自动换行');
  assert(!cfCss.includes(':not(#cfmtunnew)') && !cfCss.includes(':not(#cfmornew)') && cfCss.includes('.modal:not(#srvbox)') && cfCss.includes(' .sheet .foot>button{'), 'v1.7.60：CF 子弹窗底栏并入全站非 VPS 等宽大按钮规则');
  const cfGo = fs.readFileSync('web.go', 'utf8');
  for (const id of ['cfmtunnew', 'cfmtundetail', 'cfmtunroute', 'cfmdnsdetail', 'cfmdnsform', 'cfmornew'])
    assert(cfGo.includes('<div class="modal cfmodal" id="' + id + '"'), 'CF 子弹窗统一 .cfmodal：' + id);
  assert(cfGo.includes('<div class="cfcard"><h3>记录</h3>') && cfGo.includes('<div class="cfcard"><h3>回源</h3>'), 'CF 子弹窗表单用卡片分组');
}
// 无已保存凭证时只提示先去设置凭证，不摆三个按钮，顶部栏也不放下拉。
ctx.infraState.cfCreds = { creds: [] };
cfmHTML = ctx.cfManageBoxHTML();
assert(cfmHTML.includes('还没有已保存的凭证'), '无凭证时提示先去设置凭证');
assert(!cfmHTML.includes('隧道管理'), '无凭证时不摆三个管理按钮');
assert(ctx.cfmHeadCredHTML() === '', '无凭证时顶部栏不渲染凭证下拉');
// 行为：桩好接口，打开弹窗，点进隧道管理页。
async function flush(n) { for (let i = 0; i < n; i++) await Promise.resolve(); }
responses['api/cf/creds'] = { creds: [
  { id: 'c1', name: '主站', kind: 'token', hint: '****56' },
  { id: 'c2', name: '备用', kind: 'token', hint: '****02' },
] };
responses['api/cf/manage/server-ip'] = { ip: '203.0.113.9' };
responses['api/cf/manage/tunnels'] = { tunnels: [
  { id: 'tun-1', name: '主隧道', status: 'healthy', connections: ['203.0.113.9'], hostnames: ['a.example.com'] },
] };
responses['api/cf/zones'] = { zones: ['example.com', 'other.org'] };
el('#cfmCred').value = 'c1';
await ctx.openCFManage();
await flush(20);
assert(el('#cfmanage').classList.contains('open'), '点 CF 按钮打开管理弹窗');
assert(el('#cfmHeadCred').innerHTML.includes('id="cfmCred"') && el('#cfmHeadCred').innerHTML.includes('主站') && el('#cfmHeadCred').innerHTML.includes('备用'), '打开 CF 管理弹窗时顶部栏渲染凭证下拉并列出凭证');
assert(!el('#cfmbody').innerHTML.includes('cfcred'), 'v1.7.70：打开后 #cfmbody 里没有 .cfcred 卡片');
assert(el('#cfmbody').innerHTML.includes('隧道管理'), '管理弹窗顶层有三个按钮');
assert(!el('#cfmbody').innerHTML.includes('id="cfmTunList"'), '没进隧道页时不渲染隧道列表');
// v1.7.75：点底栏「权限」打开 #cfperms 叠在 #cfmanage 之上，关闭 #cfperms 后仍留在 #cfmanage。
ctx.closeModal('cfperms');
el('#cfmPerms').onclick();
assert(el('#cfperms').classList.contains('open') && el('#cfmanage').classList.contains('open'),
  '点 #cfmPerms 打开 #cfperms，且 #cfmanage 留在后面');
{
  const cfBodyCh = ctx.document.body.children;
  assert(cfBodyCh.lastIndexOf(el('#cfmanage')) < cfBodyCh.lastIndexOf(el('#cfperms')),
    '#cfperms 追加在 #cfmanage 之后（同一 z-index 下画在上层）');
}
ctx.closeModal('cfperms');
assert(!el('#cfperms').classList.contains('open') && el('#cfmanage').classList.contains('open'),
  '关闭 #cfperms 后回到仍打开的 #cfmanage');
// 点进隧道管理：有添加隧道按钮与隧道列表。
// v1.5.35：顶部按钮顺序是 返回、刷新、添加隧道；点添加隧道弹弹窗，不再内嵌输入框。
{
  const tunHTML = ctx.cfmTunPageHTML();
  const iBack = tunHTML.indexOf('cfmTunBack');
  const iRef = tunHTML.indexOf('cfmTunRefresh');
  const iAdd = tunHTML.indexOf('cfmTunCreate');
  assert(iBack >= 0 && iBack < iRef && iRef < iAdd, '隧道管理页按钮顺序是 返回、刷新、添加隧道');
  assert(!tunHTML.includes('cfmTunName'), '隧道管理页不再内嵌新建隧道输入框');
  assert(webGo.includes('id="cfmtunnew"'), '有添加隧道弹窗 #cfmtunnew');
}
el('#cfmNavTun').onclick();
await flush(20);
assert(el('#cfmPage').innerHTML.includes('添加隧道'), '隧道管理页有添加隧道按钮');
assert(el('#cfmTunList').innerHTML.includes('主隧道'), '隧道列表列出隧道名');
assert(el('#cfmTunList').innerHTML.includes('正常'), '隧道状态 healthy 显示正常');
assert(el('#cfmTunList').innerHTML.includes('a.example.com'), '隧道列表列出 ingress 域名');
assert(el('#cfmTunList').innerHTML.includes('203.0.113.9'), '隧道列表列出出口 IP');
assert(el('#cfmTunList').innerHTML.includes('管理'), '每条隧道有管理按钮');
assert(el('#cfmTunList').innerHTML.includes('删除'), '每条隧道有删除按钮');
// 新建隧道：点添加隧道弹弹窗，在弹窗里填名提交，成功后关弹窗。
responses['api/cf/manage/tunnel-create'] = { id: 'tun-9', name: '新隧道', status: 'inactive' };
el('#cfmTunCreate').onclick();
assert(el('#cfmtunnew').classList.contains('open'), '点添加隧道弹出新建隧道窗口');
el('#cfmTunNewName').value = '新隧道';
await el('#cfmTunNewSubmit').onclick();
await flush(20);
assert(el('#toast').textContent.includes('新隧道'), '添加隧道成功提示带隧道名');
assert(!el('#cfmtunnew').classList.contains('open'), '添加隧道成功后弹窗关闭');
// v1.5.36：点隧道“管理”弹隧道管理窗口（原来是页面内展开详情）；
// 窗口里是路由列表 + 添加路由 / 删除隧道按钮，添加路由再弹一个窗口。
assert(webGo.includes('id="cfmtundetail"'), '有隧道管理弹窗 #cfmtundetail');
assert(webGo.includes('id="cfmtunroute"'), '有添加路由弹窗 #cfmtunroute');
responses['api/cf/manage/tunnel-ingress'] = { routes: [
  { hostname: 'a.example.com', path: '/', service: 'http://127.0.0.1:8080', port: 8080, https: false },
] };
await ctx.cfmOpenTunDetail('tun-1');
await flush(20);
assert(el('#cfmtundetail').classList.contains('open'), '点隧道管理弹出隧道管理窗口');
assert(el('#cfmTunDetailTitle').textContent === '主隧道', '隧道管理窗口标题是隧道名');
assert(!el('#cfmTunList').innerHTML.includes('添加路由'), '隧道列表页不再内嵌展开的路由详情');
assert(el('#cfmTunDetailRoutes').innerHTML.includes('a.example.com'), '隧道管理窗口列出路由域名');
assert(el('#cfmTunDetailRoutes').innerHTML.includes('127.0.0.1:8080'), '路由列出回源地址');
assert(el('#cfmTunDetailBody').innerHTML.includes('添加路由'), '隧道管理窗口有添加路由按钮');
assert(el('#cfmTunDetailBody').innerHTML.includes('删除隧道'), '隧道管理窗口有删除隧道按钮');
// 点添加路由：再弹一个添加路由窗口，域名下拉列出当前凭证的域名。
el('#cfmTunRouteOpen').onclick();
assert(el('#cfmtunroute').classList.contains('open'), '点添加路由弹出添加路由窗口');
assert(el('#cfmRouteZone').innerHTML.includes('<option>example.com</option>'), '添加路由域名下拉列出当前凭证的域名');
assert(el('#cfmRouteManual').textContent.includes('手动输入完整域名'), '添加路由有手动输入切换');
// 用下拉选域名添加路由：选 example.com + 前缀 node → node.example.com。
responses['api/cf/manage/tunnel-route'] = { hostname: 'node.example.com', path: '/', port: 8080 };
el('#cfmRouteDomainManual').hidden = true;
el('#cfmRouteDomainPick').hidden = false;
el('#cfmRouteZone').value = 'example.com';
el('#cfmRouteSub').value = 'node';
el('#cfmRoutePort').value = '8080';
await el('#cfmRouteAddSubmit').onclick();
await flush(20);
assert(el('#toast').textContent.includes('node.example.com'), '下拉选域名添加路由成功提示带完整域名');
assert(!el('#cfmtunroute').classList.contains('open'), '添加路由成功后添加路由窗口关闭');
assert(el('#cfmtundetail').classList.contains('open'), '添加路由成功后隧道管理窗口还开着');
// 删除路由（确认框点确定）。
responses['api/cf/manage/tunnel-route-delete'] = {};
const delRouteP = ctx.cfmDeleteTunRoute('tun-1', 'a.example.com', '/');
ctx.cfDone(true);
await delRouteP;
await flush(20);
assert(el('#toast').textContent.includes('路由已删除'), '删除路由成功提示');
// 删除隧道（确认框点确定，写清会同时删路由与 DNS；管理窗口跟着关掉）。
responses['api/cf/manage/tunnel-delete'] = {};
const delTunP = ctx.cfmDeleteTunnel('tun-1', '主隧道');
ctx.cfDone(true);
await delTunP;
await flush(20);
assert(el('#toast').textContent.includes('Tunnel 已删除'), '删除隧道成功提示');
assert(!el('#cfmtundetail').classList.contains('open'), '删除隧道成功后隧道管理窗口关闭');
// v1.7.70：出口 IP 去重 + 连接数、未运行已停止多久、近 24h 流量。
{
  assert(ctx.cfmFmtBytes(0) === '0 B', '流量格式化 0 B');
  assert(ctx.cfmFmtBytes(1536) === '1.5 KB', '流量格式化 1.5 KB');
  assert(ctx.cfmFmtBytes(1331439862) === '1.24 GB', '流量格式化 1.24 GB');
  assert(ctx.cfmFmtBytes(2 * 1024 ** 4) === '2 TB', '流量格式化 2 TB');
  const ago = (ms) => new Date(Date.now() - ms).toISOString();
  const day = 86400000, hour = 3600000, min = 60000;
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: ago(3 * day + 5 * hour + 20 * min) }) === '已停止 3 天 5 小时', '未运行 3 天 5 小时');
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: ago(2 * hour + 10 * min) }) === '已停止 2 小时 10 分钟', '未运行 2 小时 10 分钟');
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: ago(2 * hour + 10) }) === '已停止 2 小时', '未运行 2 小时');
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: ago(45 * min) }) === '已停止 45 分钟', '未运行 45 分钟');
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: ago(30 * 1000) }) === '已停止 不到 1 分钟', '未运行不到 1 分钟');
  assert(ctx.cfmStoppedText({ status: 'inactive', conns_inactive_at: '' }) === '从未连接', '未运行且从未连接');
  assert(ctx.cfmStoppedText({ status: 'inactive' }) === '从未连接', '没有 conns_inactive_at 显示从未连接');
  assert(ctx.cfmStoppedText({ status: 'healthy', conns_inactive_at: ago(3 * day) }) === '', '运行中的隧道不显示已停止');
  responses['api/cf/manage/tunnels'] = { tunnels: [
    { id: 'tun-a', name: '去重隧道', status: 'healthy', connections: ['52.198.245.115'], conn_count: 4,
      hostnames: ['a.example.com'], traffic_24h_bytes: 1331439862 },
    { id: 'tun-b', name: '多IP隧道', status: 'degraded', connections: ['52.198.245.115', '52.198.245.116'], conn_count: 6,
      hostnames: ['b.example.com'], traffic_error: '需 Zone Analytics:Read 权限（HTTP 403：Authentication error）' },
    { id: 'tun-c', name: '停机隧道', status: 'inactive', connections: [], conn_count: 0,
      hostnames: ['c.example.com'], conns_inactive_at: ago(3 * day + 5 * hour + 20 * min), traffic_24h_bytes: 0 },
    { id: 'tun-d', name: '没连过', status: 'inactive', connections: [], conn_count: 0,
      hostnames: ['d.example.com'], conns_inactive_at: '' },
    { id: 'tun-e', name: '没域名', status: 'inactive', connections: [], conn_count: 0, hostnames: [] },
  ] };
  await ctx.cfmLoadTunnels(true);
  await flush(20);
  const h = el('#cfmTunList').innerHTML;
  assert(h.includes('52.198.245.115（4 条连接）'), '单个唯一出口 IP 且有 4 条连接时附连接数');
  assert(h.includes('1.24 GB'), '隧道卡片显示近 24h 流量 GB');
  assert(h.includes('52.198.245.115、52.198.245.116'), '多个出口 IP 去重逐个列出');
  assert(!h.includes('52.198.245.115、52.198.245.115'), '重复出口 IP 不再重复显示');
  assert(h.includes('24h 流量') && h.includes('需 Zone Analytics:Read 权限（HTTP 403：Authentication error）'), '缺少权限时显示具体权限名与 CF 返回的原文');
  const gqlErrRow = ctx.cfmTunTrafficHTML({ hostnames: ['x.example.com'], traffic_error: '查询失败: unknown field httpRequestsAdaptiveGroups' });
  assert(gqlErrRow.includes('查询失败: unknown field httpRequestsAdaptiveGroups'), '非权限 GraphQL 报错保留 CF 具体原因，不吞成笼统查询失败');
  assert(h.includes('已停止 3 天 5 小时'), '未运行隧道显示已停止多久');
  assert(h.includes('从未连接'), '从未连接的隧道显示从未连接');
  assert(h.includes('0 B'), '流量为 0 显示 0 B');
  const noHostCard = h.split('<div class="cfitem">').find(s => s.includes('没域名')) || '';
  assert(noHostCard && !noHostCard.includes('24h 流量') && !noHostCard.includes('<span>域名</span>'), '没绑域名的隧道不显示流量与域名行');
  const noHostRows = ctx.cfmTunTrafficHTML({ hostnames: [], traffic_24h_bytes: 0 });
  assert(noHostRows === '', '没绑域名时流量行渲染为空');
  const detail = ctx.cfmTunDetailHTML({ id: 'tun-c', name: '停机隧道', status: 'inactive', connections: [], conn_count: 0,
    hostnames: ['c.example.com'], conns_inactive_at: ago(45 * min), traffic_24h_bytes: 1536 });
  assert(detail.includes('已停止 45 分钟') && detail.includes('1.5 KB'), '隧道详情弹窗显示停机时长与 24h 流量');
}
// 切凭证后隧道列表按新凭证重拉。
responses['api/cf/manage/tunnels'] = { tunnels: [
  { id: 'tun-2', name: '备用隧道', status: 'down', connections: [], hostnames: [] },
] };
el('#cfmCred').value = 'c2';
await el('#cfmCred').onchange();
await flush(20);
assert(el('#cfmTunList').innerHTML.includes('备用隧道'), '切凭证后隧道列表按新凭证重拉');
assert(!el('#cfmTunList').innerHTML.includes('主隧道'), '切凭证后旧凭证的隧道不再显示');
// DNS 管理：先列出所有域名。
el('#cfmNavDNS').onclick();
await flush(20);
assert(el('#cfmPage').innerHTML.includes('DNS 管理'), 'DNS 管理页');
assert(el('#cfmDNSZoneList').innerHTML.includes('example.com'), 'DNS 管理列出域名 example.com');
assert(el('#cfmDNSZoneList').innerHTML.includes('other.org'), 'DNS 管理列出域名 other.org');
// v1.7.59：DNS 列表日常加载不带 refresh（吃 3 分钟缓存），只有点刷新才带 refresh。
{
  const realFetchCF58 = ctx.fetch;
  let lastZoneBody = null;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/cf/zones' && opts && opts.body) lastZoneBody = JSON.parse(opts.body);
    return realFetchCF58(url, opts);
  };
  await ctx.cfmLoadDNSZones();
  await flush(20);
  assert(lastZoneBody && lastZoneBody.refresh === undefined, 'DNS 域名列表日常加载不带 refresh，走 3 分钟缓存');
  await ctx.cfmLoadDNSZones(true);
  await flush(20);
  assert(lastZoneBody && lastZoneBody.refresh === true, '点刷新 DNS 域名列表带 refresh 强制重查');
  ctx.fetch = realFetchCF58;
}
// 点进一个域名：解析记录列表 + SSL 设置 + 新增解析表单（8 种类型）。
responses['api/cf/manage/dns-list'] = { records: [
  { id: 'r1', type: 'A', name: 'www.example.com', content: '203.0.113.9', proxied: true, ttl: 1 },
  { id: 'r2', type: 'MX', name: 'example.com', content: 'mail.example.com', priority: 10, proxied: false, ttl: 3600 },
] };
responses['api/cf/manage/zone-ssl'] = { zone: 'example.com', ssl: 'flexible' };
// 点进一个域名：弹域名管理窗口，里面是解析记录列表 + SSL 设置 + 新增解析按钮。
// v1.5.35：域名详情与新增/修改解析的表单都改成弹窗，不再是页面内嵌。
assert(webGo.includes('id="cfmdnsdetail"'), '有域名管理弹窗 #cfmdnsdetail');
assert(webGo.includes('id="cfmdnsform"'), '有新增或修改解析弹窗 #cfmdnsform');
await ctx.cfmOpenDNSZone('example.com');
await flush(20);
assert(el('#cfmdnsdetail').classList.contains('open'), '点域名管理弹出域名窗口');
assert(el('#cfmDNSDetailTitle').textContent === 'example.com', '域名窗口标题是当前域名');
assert(el('#cfmDNSDetailBody').innerHTML.includes('SSL'), '域名窗口有 SSL 设置');
assert(el('#cfmZoneSSLNow').textContent.includes('灵活'), '域名窗口显示当前 SSL 模式');
assert(el('#cfmDNSRecList').innerHTML.includes('www.example.com'), '域名窗口列出解析记录');
assert(el('#cfmDNSRecList').innerHTML.includes('优先级 10'), 'MX 记录显示优先级');
assert(el('#cfmDNSRecList').innerHTML.includes('小黄云开启'), 'A 记录显示小黄云状态');
assert(el('#cfmDNSRecList').innerHTML.includes('关小黄云'), '已开小黄云的记录有“关小黄云”按钮');
assert(el('#cfmDNSRecList').innerHTML.includes('修改'), '每条记录有修改按钮');
assert(el('#cfmDNSRecList').innerHTML.includes('删除'), '每条记录有删除按钮');
assert(el('#cfmDNSDetailBody').innerHTML.includes('新增解析'), '域名窗口有新增解析按钮');
assert(el('#cfmDNSDetailBody').innerHTML.includes('cfmDNSRecRefresh'), '域名窗口有解析记录刷新按钮');
{
  const realFetchCF58b = ctx.fetch;
  let lastDnsBody = null;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/cf/manage/dns-list' && opts && opts.body) lastDnsBody = JSON.parse(opts.body);
    return realFetchCF58b(url, opts);
  };
  await ctx.cfmLoadDNSRecords();
  await flush(20);
  assert(lastDnsBody && lastDnsBody.refresh === undefined, 'DNS 解析记录日常加载不带 refresh，走 3 分钟缓存');
  await ctx.cfmLoadDNSRecords(true);
  await flush(20);
  assert(lastDnsBody && lastDnsBody.refresh === true, '刷新解析记录带 refresh 强制重查');
  ctx.fetch = realFetchCF58b;
}
// 新增/修改解析的 8 种类型在 #cfmdnsform 弹窗的静态表单里（web.go）。
{
  const formGo = webGo.slice(webGo.indexOf('id="cfmdnsform"'));
  for (const t of ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'CAA']) {
    assert(formGo.includes('<option>' + t + '</option>'), '新增解析弹窗有 ' + t + ' 类型');
  }
}
// 点新增解析：弹新增解析窗口，标题是新增解析。
el('#cfmDNSRecNew').onclick();
assert(el('#cfmdnsform').classList.contains('open'), '点新增解析弹出新增解析窗口');
assert(el('#cfmDNSFormTitle').textContent === '新增解析', '新增解析窗口标题是新增解析');
// 换类型出对应字段：SRV 出服务/协议/端口，MX 出优先级。
el('#cfmDNSRecType').value = 'SRV';
ctx.cfmDNSSetType();
assert(el('#cfmDNSRecFields').innerHTML.includes('cfmDNSF_Service'), '选 SRV 时出服务字段');
assert(el('#cfmDNSRecFields').innerHTML.includes('cfmDNSF_Port'), '选 SRV 时出端口字段');
el('#cfmDNSRecType').value = 'MX';
ctx.cfmDNSSetType();
assert(el('#cfmDNSRecFields').innerHTML.includes('cfmDNSF_Priority'), '选 MX 时出优先级字段');
// 改 SSL 模式：选完全，保存后显示新模式。
responses['api/cf/manage/zone-ssl-set'] = { zone: 'example.com', ssl: 'full' };
el('#cfmZoneSSL').value = 'full';
await ctx.cfmSetZoneSSL();
await flush(20);
assert(el('#cfmZoneSSLNow').textContent.includes('完全'), '改 SSL 后显示新模式');
// 点修改：表单填好原记录，按钮变成保存修改，弹修改解析窗口。
ctx.cfmDNSStartEdit('r1');
assert(el('#cfmDNSRecSubmit').textContent === '保存修改', '点修改后按钮变成保存修改');
assert(el('#cfmDNSRecName').value === 'www', '修改表单填好主机记录');
assert(el('#cfmdnsform').classList.contains('open'), '点修改弹出修改解析窗口');
// 点小黄云开关：r1 原来是开的，关掉后提示已关闭。
responses['api/cf/manage/dns-update'] = {};
await ctx.cfmDNSToggleProxied('r1');
await flush(20);
assert(el('#toast').textContent.includes('小黄云已关闭'), '点小黄云开关后提示已关闭');
// 回源管理：点进来直接列出所有规则（带所属域名与 SSL 模式）。
responses['api/cf/manage/origin-list-all'] = { rules: [
  { index: 0, id: 'rule-abc', description: 'Auto_Script:VLESS_WSTLS_CDN_cdn.example.com', expression: '(http.host eq "cdn.example.com")', domain: 'cdn.example.com', port: 8080, enabled: true, zone: 'example.com', ssl: 'full', host_header: 'hh.example.com', origin_host: 'oh.example.com', sni: 'sni.example.com' },
  { index: 0, id: 'rule-def', description: 'Auto_Script:VLESS_WSTLS_CDN_cdn.other.org', expression: '(http.host eq "cdn.other.org")', domain: 'cdn.other.org', port: 9090, enabled: true, zone: 'other.org', ssl: 'flexible' },
] };
el('#cfmNavOR').onclick();
await flush(20);
assert(el('#cfmORAllList').innerHTML.includes('cdn.example.com'), '回源管理直接列出规则域名');
assert(el('#cfmORAllList').innerHTML.includes('端口 8080'), '回源规则列出端口');
assert(el('#cfmORAllList').innerHTML.includes('所属域名 example.com'), '回源规则标明所属域名');
assert(el('#cfmORAllList').innerHTML.includes('完全'), '回源规则显示 SSL 模式');
assert(el('#cfmORAllList').innerHTML.includes('Host hh.example.com') && el('#cfmORAllList').innerHTML.includes('目标主机 oh.example.com') && el('#cfmORAllList').innerHTML.includes('SNI sni.example.com'), 'v1.7.71：回源卡片一行徽章显示 Host/目标主机/SNI 摘要');
assert(!el('#cfmORAllList').innerHTML.includes('data-cfmordel='), 'v1.7.70：回源列表不再直接放删除按钮');
assert(el('#cfmORAllList').innerHTML.includes('data-cfmormng=') && el('#cfmORAllList').innerHTML.includes('>管理<'), 'v1.7.70：回源列表每条规则改成「管理」按钮');
// v1.7.71：回源卡片压缩——「管理」在标题同一行，不再有底部按钮行，端口为 0 不占位。
{
  const orList = el('#cfmORAllList').innerHTML;
  assert(orList.includes('cfitem cfitem-or') && !orList.includes('cfitem-acts'), 'v1.7.71：回源卡片加 .cfitem-or、去掉底部 .cfitem-acts 按钮行');
  assert(orList.indexOf('cfitem-head') < orList.indexOf('data-cfmormng="1"') && orList.indexOf('data-cfmormng="1"') < orList.indexOf('cfm-orinfo'), 'v1.7.71：「管理」按钮移入 .cfitem-head 标题同行、位于徽章信息行之前');
  const compactNoPort = ctx.cfmOriginRowHTML({ index: 0, id: 'r0', description: '只改主机头', expression: '(http.host eq "h.example.com")', domain: 'h.example.com', port: 0, enabled: true, zone: 'example.com', ssl: '', host_header: 'hh.internal', origin_host: '', sni: 'sni.internal' });
  assert(!compactNoPort.includes('端口') && compactNoPort.includes('Host hh.internal') && compactNoPort.includes('SNI sni.internal'), 'v1.7.71：只设 Host/SNI 的规则没有端口徽章，仍显示 Host/SNI');
  assert(adminCss.includes('.cfitem.cfitem-or{padding:7px 10px}') && adminCss.includes('.cfitem-or .cfmormng{') && adminCss.includes('.cfitem-or .cfbadges{margin-top:4px;gap:4px;align-items:center}'), 'v1.7.71：回源卡片压缩样式限定在 .cfitem-or');
  assert(adminCss.includes('.cfitem{border:1px solid var(--line);border-radius:10px;background:#12161d;padding:10px 12px;min-width:0}'), 'v1.7.71：基础 .cfitem 卡片 padding 不变（不影响隧道与 DNS 列表）');
  assert(adminCss.includes('.cfg2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 10px;margin-bottom:10px;min-width:0}') && adminCss.includes('#cfmornew .sheet .body{flex:0 1 auto;min-height:0;overflow-y:auto'), 'v1.7.71：回源弹窗紧凑双列字段且内容多时内部可滚');
}
// v1.5.35：新建回源规则按钮移到 返回、刷新 后面；点开弹弹窗，不再内嵌表单。
{
  const orHTML = ctx.cfmORPageHTML();
  const iBack = orHTML.indexOf('cfmORBack');
  const iRef = orHTML.indexOf('cfmORRefresh');
  const iNew = orHTML.indexOf('cfmORNew');
  assert(iBack >= 0 && iBack < iRef && iRef < iNew, '回源管理页按钮顺序是 返回、刷新、新建回源规则');
  assert(!orHTML.includes('cfmORPrefix'), '回源管理页不再内嵌新建规则表单');
  assert(webGo.includes('id="cfmornew"'), '有新建回源规则弹窗 #cfmornew');
  for (const id of ['cfmORDesc', 'cfmORMatchMode', 'cfmORNewExpr', 'cfmORHostHeader', 'cfmOROriginHost', 'cfmORSNI', 'cfmOREDomain', 'cfmOREExpr'])
    assert(webGo.includes('id="' + id + '"'), 'v1.7.71：回源弹窗补齐字段 ' + id);
}
{
  const sentOR = {};
  const realFetchOR = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentOR[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchOR(url, opts);
  };
  responses['api/cf/manage/origin-add'] = { domain: 'cdn.example.com' };
  el('#cfmORNew').onclick();
  assert(el('#cfmornew').classList.contains('open'), '点新建回源规则弹出新建窗口');
  assert(el('#cfmORTitle').textContent === '新建回源规则', '新建模式标题正确');
  assert(!el('#cfmORNewCard').hidden && el('#cfmOREditCard').hidden && !el('#cfmORSSLField').hidden, '新建模式显示域名前缀卡与 SSL 选择、隐藏管理卡');
  assert(!el('#cfmORAdd').hidden && el('#cfmORDelete').hidden && el('#cfmORSave').hidden, '新建模式底栏只有取消与新建规则');
  assert(el('#cfmORMatchMode').value === 'prefix' && !el('#cfmORPrefixField').hidden && el('#cfmORNewExprField').hidden, 'v1.7.71：新建默认域名前缀模式，自定义表达式输入框隐藏');
  el('#cfmORZone').value = 'example.com';
  el('#cfmORPrefix').value = 'cdn';
  // 未填任何回源重写项：前端拦住不发请求。
  await el('#cfmORAdd').onclick();
  await flush(20);
  assert(el('#toast').textContent.includes('至少填写一项回源重写') && !sentOR['api/cf/manage/origin-add'], 'v1.7.71：重写项全空时前端提示且不发请求');
  // 填完整字段新建（前缀模式）：description / host_header / origin_host / port / sni / ssl。
  el('#cfmORDesc').value = 'CDN 回源';
  el('#cfmORHostHeader').value = 'hh.example.net';
  el('#cfmOROriginHost').value = 'oh.example.net';
  el('#cfmORPort').value = '8080';
  el('#cfmORSNI').value = 'sni.example.net';
  el('#cfmORSSL').value = 'full';
  await el('#cfmORAdd').onclick();
  await flush(20);
  const ab = sentOR['api/cf/manage/origin-add'] || {};
  assert(ab.zone === 'example.com' && ab.prefix === 'cdn' && !('expression' in ab), 'v1.7.71：前缀模式新建发送 prefix 不发 expression');
  assert(ab.description === 'CDN 回源' && ab.host_header === 'hh.example.net' && ab.origin_host === 'oh.example.net' && ab.port === 8080 && ab.sni === 'sni.example.net' && ab.ssl === 'full', 'v1.7.71：新建请求带齐 description 与 4 项回源重写及 SSL');
  assert(el('#toast').textContent.includes('cdn.example.com'), '新建回源规则成功提示带域名');
  assert(!el('#cfmornew').classList.contains('open'), '新建回源规则成功后弹窗关闭');
  // 切到自定义表达式新建：不发前缀，可只填 SNI 不填端口。
  responses['api/cf/manage/origin-add'] = { domain: '', expression: 'starts_with(http.request.uri.path, "/api")' };
  el('#cfmORNew').onclick();
  el('#cfmORMatchMode').value = 'expr';
  ctx.cfmORSyncMatchMode();
  assert(el('#cfmORPrefixField').hidden && !el('#cfmORNewExprField').hidden, 'v1.7.71：切到自定义表达式后隐藏前缀、显示表达式输入框');
  el('#cfmORZone').value = 'example.com';
  el('#cfmORNewExpr').value = 'starts_with(http.request.uri.path, "/api")';
  el('#cfmORSNI').value = 'api.example.net';
  await el('#cfmORAdd').onclick();
  await flush(20);
  const ab2 = sentOR['api/cf/manage/origin-add'] || {};
  assert(ab2.expression === 'starts_with(http.request.uri.path, "/api")' && !('prefix' in ab2), 'v1.7.71：自定义表达式新建发送 expression 不发 prefix');
  assert(ab2.port === 0 && ab2.sni === 'api.example.net', 'v1.7.71：只填 SNI 时 port=0 照常提交');
  assert(el('#toast').textContent.includes('starts_with') && !el('#cfmornew').classList.contains('open'), 'v1.7.71：表达式新建成功提示并关闭弹窗');
  // v1.7.70/1.7.71：回源规则「管理」弹窗回显完整字段，可保存修改，也可在弹窗内删除。
  ctx.cfmOpenORManage('example.com', 0, 'cdn.example.com', 'rule-abc');
  assert(el('#cfmornew').classList.contains('open'), '点回源规则「管理」打开管理弹窗');
  assert(el('#cfmORTitle').textContent === '管理回源规则', '管理模式标题是 管理回源规则');
  assert(el('#cfmORNewCard').hidden && !el('#cfmOREditCard').hidden, '管理模式显示规则卡、隐藏新建域名卡');
  assert(!el('#cfmORSSLField').hidden, 'v1.7.71：管理模式也显示 SSL 模式字段');
  assert(!el('#cfmORDelete').hidden && !el('#cfmORSave').hidden && el('#cfmORAdd').hidden, '管理模式底栏显示删除规则与保存修改、隐藏新建规则');
  assert(el('#cfmOREDomain').value === 'cdn.example.com' && el('#cfmORPort').value === '8080' && el('#cfmOREEnabled').value === '1', '管理弹窗回显域名/端口/启用状态');
  assert(el('#cfmOREExpr').value.includes('http.host eq "cdn.example.com"') && el('#cfmOREZone').textContent === 'example.com', 'v1.7.71：管理弹窗回显所属域名与匹配表达式');
  assert(el('#cfmORDesc').value.includes('Auto_Script:VLESS_WSTLS_CDN_cdn.example.com'), 'v1.7.71：管理弹窗回显规则名称');
  assert(el('#cfmORHostHeader').value === 'hh.example.com' && el('#cfmOROriginHost').value === 'oh.example.com' && el('#cfmORSNI').value === 'sni.example.com', 'v1.7.71：管理弹窗回显 Host Header/目标主机/SNI');
  assert(el('#cfmORSSLNow').textContent.includes('完全') && el('#cfmORSSL').value === 'keep', 'v1.7.71：管理弹窗显示当前 SSL 模式且默认保持当前');
  // 匹配域名 ↔ 表达式双向联动。
  el('#cfmOREDomain').value = 'cdn2.example.com';
  el('#cfmOREDomain').oninput();
  assert(el('#cfmOREExpr').value === '(http.host eq "cdn2.example.com")', 'v1.7.71：改匹配域名联动改写表达式 host');
  el('#cfmOREExpr').value = '(http.host eq "cdn3.example.com" and http.request.uri.path eq "/x")';
  el('#cfmOREExpr').oninput();
  assert(el('#cfmOREDomain').value === 'cdn3.example.com', 'v1.7.71：改表达式里的 host 联动匹配域名');
  // 清空全部重写项保存被前端拦住。
  ctx.cfmOpenORManage('example.com', 0, 'cdn.example.com', 'rule-abc');
  el('#cfmORHostHeader').value = '';
  el('#cfmOROriginHost').value = '';
  el('#cfmORPort').value = '';
  el('#cfmORSNI').value = '';
  delete sentOR['api/cf/manage/origin-update'];
  await el('#cfmORSave').onclick();
  await flush(20);
  assert(el('#toast').textContent.includes('至少填写一项回源重写') && !sentOR['api/cf/manage/origin-update'], 'v1.7.71：管理弹窗清空全部重写项时提示且不发请求');
  // 端口越界被前端拦住。
  el('#cfmORHostHeader').value = 'hh.example.com';
  el('#cfmORPort').value = '70000';
  await el('#cfmORSave').onclick();
  await flush(20);
  assert(el('#toast').textContent.includes('回源端口需为 1–65535') && !sentOR['api/cf/manage/origin-update'], 'v1.7.71：端口越界时提示 1–65535 且不发请求');
  // 正常保存：改域名/名称/4 项重写/停止/SSL。
  ctx.cfmOpenORManage('example.com', 0, 'cdn.example.com', 'rule-abc');
  el('#cfmOREDomain').value = 'cdn2.example.com';
  el('#cfmORDesc').value = '新名称';
  el('#cfmORHostHeader').value = 'hh2.example.net';
  el('#cfmOROriginHost').value = 'oh2.example.net';
  el('#cfmORPort').value = '8443';
  el('#cfmORSNI').value = 'sni2.example.net';
  el('#cfmOREEnabled').value = '0';
  el('#cfmORSSL').value = 'full';
  responses['api/cf/manage/origin-update'] = { rule: { domain: 'cdn2.example.com', port: 8443, enabled: false } };
  await el('#cfmORSave').onclick();
  await flush(20);
  const ub = sentOR['api/cf/manage/origin-update'] || {};
  assert(ub.zone === 'example.com' && ub.index === 0 && ub.domain === 'cdn.example.com' && ub.rule_id === 'rule-abc', '保存回源规则请求带定位信息与规则 id');
  assert(ub.new_domain === 'cdn2.example.com' && ub.expression === '(http.host eq "cdn2.example.com")', 'v1.7.71：只改域名时同步改写并发送完整表达式');
  assert(ub.description === '新名称' && ub.host_header === 'hh2.example.net' && ub.origin_host === 'oh2.example.net' && ub.port === 8443 && ub.sni === 'sni2.example.net', 'v1.7.71：保存回源规则请求带齐名称与 4 项重写');
  assert(ub.port === 8443 && ub.enabled === false && ub.ssl === 'full', '保存回源规则请求带新端口/启用状态/SSL');
  assert(el('#toast').textContent.includes('回源规则已保存') && !el('#cfmornew').classList.contains('open'), '保存回源规则成功提示并关闭弹窗');
  ctx.cfmOpenORManage('example.com', 0, 'cdn.example.com', 'rule-abc');
  responses['api/cf/manage/origin-delete'] = { domain: 'cdn.example.com' };
  const delP = el('#cfmORDelete').onclick();
  ctx.cfDone(true);
  await delP;
  await flush(20);
  const db = sentOR['api/cf/manage/origin-delete'] || {};
  assert(db.zone === 'example.com' && db.index === 0 && db.domain === 'cdn.example.com' && db.rule_id === 'rule-abc', '弹窗内删除回源规则请求带定位信息与规则 id');
  assert(el('#toast').textContent.includes('回源规则已删除') && !el('#cfmornew').classList.contains('open'), '弹窗内删除回源规则成功提示并关闭弹窗');
  ctx.fetch = realFetchOR;
}
// 回源汇总失败时回退到按域名单独查，不整个空掉。
responses['api/cf/manage/origin-list-all'] = { error: ' zones 读不到' };
await ctx.cfmLoadOriginAll();
await flush(20);
assert(el('#cfmORFallback').innerHTML.includes('按域名查回源规则'), '回源汇总失败时回退到按域名查');
responses['api/cf/manage/origin-list'] = { rules: [
  { index: 0, description: 'Auto_Script:VLESS_WSTLS_CDN_cdn.example.com', domain: 'cdn.example.com', port: 8080, enabled: true },
], ssl: 'full' };
el('#cfmORFBZone').value = 'example.com';
await ctx.cfmLoadOriginListFB();
await flush(20);
assert(el('#cfmORDelList').innerHTML.includes('cdn.example.com'), '回退后按域名能拉到规则');
// v1.7.49：回源/隧道列表加速——刷新带 refresh 强制重查；单项失败标明不拖垮整表。
{
  const realFetchV1749 = ctx.fetch;
  const sent1749 = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) sent1749[url] = JSON.parse(opts.body);
    return realFetchV1749(url, opts);
  };
  responses['api/cf/manage/origin-list-all'] = { rules: [
    { index: 0, description: 'r', domain: 'cdn.example.com', port: 8080, enabled: true, zone: 'example.com', ssl: 'full' },
  ], zone_errors: [{ zone: 'bad.org', error: 'boom' }] };
  await ctx.cfmLoadOriginAll(true);
  await flush(20);
  assert((sent1749['api/cf/manage/origin-list-all'] || {}).refresh === true, '点刷新查回源带 refresh 强制重查');
  assert(el('#cfmORAllList').innerHTML.includes('cdn.example.com'), '单域名失败时其他规则照常显示');
  assert(el('#cfmORAllList').innerHTML.includes('bad.org') && el('#cfmORAllList').innerHTML.includes('查询失败'), '失败域名在回源列表标明');
  responses['api/cf/manage/tunnels'] = { tunnels: [
    { id: 'tun-1', name: '主隧道', status: 'healthy', connections: [], hostnames: [], ingress_error: 'boom' },
  ] };
  await ctx.cfmLoadTunnels(true);
  await flush(20);
  assert((sent1749['api/cf/manage/tunnels'] || {}).refresh === true, '点刷新查隧道带 refresh 强制重查');
  assert(el('#cfmTunList').innerHTML.includes('路由读取失败'), '隧道 ingress 失败在列表标明');
  ctx.fetch = realFetchV1749;
}
// v1.5.37：删回源规则带上域名与规则 id，后端核对一致才删。
{
  const realFetchV1537 = ctx.fetch;
  const sent = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) sent[url] = JSON.parse(opts.body);
    if (url === 'api/cf/manage/tunnel-delete') {
      const b = JSON.parse(opts.body);
      return { ok: true, status: 200, json: async () => (b.force ? {} : { error: '本机 cloudflared 正在用这个隧道' }) };
    }
    return realFetchV1537(url, opts);
  };
  responses['api/cf/manage/origin-delete'] = { domain: 'cdn.example.com' };
  const delP = ctx.cfmDeleteOriginRule('example.com', '0', 'cdn.example.com', null, 'rule-abc');
  ctx.cfDone(true);
  await delP;
  await flush(20);
  const ob = sent['api/cf/manage/origin-delete'] || {};
  assert(ob.domain === 'cdn.example.com' && ob.rule_id === 'rule-abc' && ob.index === 0, '删回源规则请求带域名与规则 id');
  // 删本机正在用的隧道：先报在用，确认后带 force 再删。
  {
    const p = ctx.cfmDeleteTunnel('11111111-1111-1111-1111-111111111111', '本机隧道');
    ctx.cfDone(true);
    await flush(20);
    ctx.cfDone(true);
    await p;
    await flush(20);
  }
  assert((sent['api/cf/manage/tunnel-delete'] || {}).force === true, '本机在用的隧道确认后带 force 重删');
  assert(el('#toast').textContent.includes('Tunnel 已删除'), '确认后隧道删除成功');
  // 切凭证后，旧凭证发出、晚回来的响应丢掉。
  const staleP = ctx.cfmPost('api/cf/manage/tunnels', { cred_id: 'c1' });
  el('#cfmCred').value = 'c1';
  el('#cfmCred').onchange();
  assert((await staleP) === null, '切凭证前发出的请求晚回来时丢弃');
  const freshR = await ctx.cfmPost('api/cf/manage/tunnels', { cred_id: 'c1' });
  assert(freshR && !freshR.error, '切凭证后新发的请求照常返回');
  ctx.fetch = realFetchV1537;
  await flush(20);
}
// v1.7.59：切 CF 子标签页 / 重开弹窗不带 refresh，只有刷新按钮才强制重查。
{
  const realFetchCF58c = ctx.fetch;
  const sentCF58 = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentCF58[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchCF58c(url, opts);
  };
  responses['api/cf/creds'] = { creds: [{ id: 'c1', name: '主站', kind: 'token', hint: '****56' }] };
  responses['api/cf/zones'] = { zones: ['example.com'] };
  responses['api/cf/manage/tunnels'] = { tunnels: [] };
  responses['api/cf/manage/origin-list-all'] = { rules: [] };
  await ctx.openCFManage();
  await flush(20);
  el('#cfmCred').value = 'c1';
  el('#cfmNavTun').onclick();
  await flush(20);
  assert(sentCF58['api/cf/manage/tunnels'] && sentCF58['api/cf/manage/tunnels'].refresh === undefined, '切到隧道页不带 refresh，吃 3 分钟缓存');
  el('#cfmNavDNS').onclick();
  await flush(20);
  assert(sentCF58['api/cf/zones'] && sentCF58['api/cf/zones'].refresh === undefined, '切到 DNS 页不带 refresh，吃 3 分钟缓存');
  el('#cfmNavOR').onclick();
  await flush(20);
  assert(sentCF58['api/cf/manage/origin-list-all'] && sentCF58['api/cf/manage/origin-list-all'].refresh === undefined, '切到回源页不带 refresh，吃 3 分钟缓存');
  ctx.fetch = realFetchCF58c;
}
// 无已保存凭证时打开弹窗：只提示先去设置凭证，顶部栏也不放下拉。
responses['api/cf/creds'] = { creds: [] };
await ctx.openCFManage();
await flush(20);
assert(el('#cfmbody').innerHTML.includes('还没有已保存的凭证'), '打开弹窗无凭证时提示先去设置凭证');
assert(!el('#cfmbody').innerHTML.includes('隧道管理'), '打开弹窗无凭证时不摆三个按钮');
assert(el('#cfmHeadCred').innerHTML === '', '无凭证打开弹窗时顶部栏干净无下拉');

// v1.5.33 CDN 显示回归：后端修的是 fillNodeRuntime 里先算 CDNDomains
// 后赋 Links 的顺序 bug（cdn_domains 永远是空）；这里断言前端渲染确实认
// cdn_domains——CDN 弹窗“已开的 CDN”列出域名、不再写“还没有开 CDN”，
// 节点卡片打 CDN 标签。
const cdnOn = ctx.cdnBoxHTML({ cdn_domains: ['cdn.example.com'] });
assert(cdnOn.includes('cdn.example.com'), 'CDN 弹窗“已开的 CDN”列出已开域名');
assert(!cdnOn.includes('还没有开 CDN'), '有 CDN 时弹窗不再写“还没有开 CDN”');
assert(ctx.cdnBoxHTML({ cdn_domains: [] }).includes('还没有开 CDN'), '没开 CDN 时弹窗写“还没有开 CDN”');
assert(ctx.nodeBadges({ port_ok: { tcp: true }, cdn_domains: ['cdn.example.com'] }).includes('CDN'), '节点卡片有 CDN 时打 CDN 标签');
assert(!ctx.nodeBadges({ port_ok: { tcp: true }, cdn_domains: [] }).includes('CDN'), '节点卡片没 CDN 时不打 CDN 标签');



// ---- v1.6.0 多 VPS ----
{
  // 默认本机：不带 X-Fanout-Server
  assert(ctx.srvCur === 'local', '默认操作本机');
  assert(!(ctx.srvOpts({}).headers || {})['X-Fanout-Server'], '本机请求不带 X-Fanout-Server');
  assert(ctx.srvOpts({headers: {'Content-Type': 'application/json'}}, 'ab12').headers['X-Fanout-Server'] === 'ab12', '指定 VPS 时带 X-Fanout-Server');
  assert(ctx.srvOpts({headers: {'Content-Type': 'application/json'}}, 'ab12').headers['Content-Type'] === 'application/json', '带 VPS 头时保留原有头');
  // 只有本机：切换器与多选都隐藏
  ctx.srvList = [{id: 'local', name: '本机', online: true}];
  ctx.renderSrvSwitch();
  assert(el('#srvSelWrap').hidden === true, '没有子机时隐藏 VPS 切换器');
  ctx.ncSrvRender();
  assert(el('#ncSrvWrap').hidden === true, '没有子机时添加入站不显示 VPS 多选');
  assert(JSON.stringify(ctx.ncSrvPicked()) === '["local"]', '没有子机时只发给本机');
  // 有子机
  ctx.srvList = [
    {id: 'local', name: '本机', online: true, info: {hostname: 'm', version: 'v1.6.0', singbox_running: true, cpu: 3.5, mem: 40, uptime: 90000}},
    {id: 'ab12', name: '东京', host: '1.2.3.4', online: true, info: {hostname: 'tyo', version: 'v1.6.0', singbox_running: false, cpu: 1, mem: 20, uptime: 120}},
    {id: 'cd34', name: '<b>大阪</b>', host: '5.6.7.8', online: false, error: '离线：端口未开放'},
  ];
  ctx.renderSrvSwitch();
  assert(el('#srvSelWrap').hidden === false, '有子机时显示 VPS 切换器');
  assert(el('#srvSel').innerHTML.includes('东京') && el('#srvSel').innerHTML.includes('（离线）'), '切换器列出 VPS 并标离线');
  assert(!el('#srvSel').innerHTML.includes('<b>'), 'VPS 名称转义');
  ctx.renderSrvBox();
  const box = el('#srvList').innerHTML;
  assert(box.includes('sing-box 停止') && box.includes('<span>CPU</span><b>1%</b>'), 'VPS 列表显示 sing-box / CPU');
  assert(!box.includes('tyo') && !box.includes('v1.6.0') && !box.includes('1.2.3.4') && !box.includes('5.6.7.8'), 'VPS 列表不显示主机名、版本、地址');
  assert(box.includes('离线：端口未开放'), 'VPS 列表显示离线原因');
  assert(box.includes('data-srvdel="ab12"') && !box.includes('data-srvdel="local"'), '本机不能删除，子机可以');
  assert(ctx.fmtUptime(90000) === '1天1时', '运行时间格式');
  ctx.ncSrvRender();
  assert(el('#ncSrvWrap').hidden === false, '有子机时添加入站显示 VPS 多选');
  assert(el('#ncSrvList').innerHTML.includes('全部') && el('#ncSrvList').innerHTML.includes('value="local" checked'), '多选默认只勾当前 VPS（本机）');
  // 多选：模拟勾选框
  const boxes = [{value: 'local', checked: true}, {value: 'ab12', checked: true}, {value: 'cd34', checked: false}];
  const realQSA = ctx.document.querySelectorAll;
  ctx.document.querySelectorAll = (sel) => sel.includes('ncSrv') ? boxes : [];
  assert(JSON.stringify(ctx.ncSrvPicked()) === '["local","ab12"]', '取到勾选的 VPS');
  ctx.document.querySelectorAll = realQSA;
  // 并发创建：一台成功、一台端口占用、一台离线，互不影响
  const realFetch = ctx.fetch;
  const seen = [];
  ctx.fetch = async (url, opts) => {
    const sid = (opts && opts.headers && opts.headers['X-Fanout-Server']) || 'local';
    seen.push(sid + ' ' + url);
    const body = sid === 'local' ? {node: {tag: 'vless-reality-2'}}
      : sid === 'ab12' ? {error: '端口 443 已被占用'} : {error: '大阪：离线'};
    return {ok: sid === 'local', status: sid === 'cd34' ? 502 : 200, json: async () => body};
  };
  const res = await ctx.createOnServers({protocol: 'vless', port: 443}, ['local', 'ab12', 'cd34']);
  ctx.fetch = realFetch;
  assert(seen.filter(x => x.endsWith('api/nodes/create')).length === 3, '每台各发一次创建'); // v1.8.7 成功那台还会发 reload-ack，不计入创建
  assert(res[0].ok && res[0].tag === 'vless-reality-2', '本机成功');
  assert(!res[1].ok && res[1].error.includes('占用'), '东京失败：端口占用');
  assert(!res[2].ok && res[2].error.includes('离线'), '大阪失败：离线');
  const rh = ctx.ncResultHTML(res);
  assert(rh.includes('成功') && rh.includes('失败：端口 443 已被占用') && rh.includes('&lt;b&gt;'), '逐台显示结果并转义');
  // 选中的 VPS 被删：自动回本机
  ctx.srvCur = 'gone';
  responses['api/servers'] = {servers: [{id: 'local', name: '本机', online: true}]};
  await ctx.loadServers();
  assert(ctx.srvCur === 'local', '选中的 VPS 不在了自动回到本机');
  assert(store.get('fanout-server') === 'local', '选择记在 localStorage');
  // 切换 VPS 后请求带头
  responses['api/servers'] = {servers: [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}]};
  await ctx.loadServers();
  ctx.srvSwitch('ab12');
  assert(ctx.srvCur === 'ab12' && store.get('fanout-server') === 'ab12', '切换到子机并记住');
  let hdr = null;
  ctx.fetch = async (url, opts) => { hdr = opts && opts.headers; return {ok: true, status: 200, json: async () => ({})}; };
  await ctx.postJSON('/api/nodes/delete', {file: 'x'});
  assert(hdr && hdr['X-Fanout-Server'] === 'ab12', '切换后 postJSON 带当前 VPS');
  await ctx.api('/api/nodes');
  assert(hdr && hdr['X-Fanout-Server'] === 'ab12', '切换后 api() 带当前 VPS');
  ctx.fetch = realFetch;
  ctx.srvSwitch('local');
}

// ---- 切换 VPS：界面立刻换成新 VPS 的，不用刷新整页 ----
// 用户报的：「切换vps后 添加用户 按钮还要刷新一下才能切换」。
// 根因：srvSwitch 只重画顶栏和当前标签页，nodesState 还是上一台 VPS 的，
// 而「添加用户」表单是拿 nodesState 列的入站。
{
  const realFetch = ctx.fetch;
  const DATA = {
    local: {tag: 'local-1', file: 'local-1.json', certs: ['local.example.com'], sni: ['local.site']},
    ab12: {tag: 'ab12-1', file: 'ab12-1.json', certs: ['ab12.example.com'], sni: ['ab12.site']},
  };
  const mkNode = d => ({file: d.file, kind: 'vless-ws', number: 1, tag: d.tag, protocol: 'vless', port: 443,
    users: [], port_ok: {tcp: true}, cdn_domains: [], links: []});
  const combos = ctx.nodesState.combos;
  ctx.fetch = async (url, opts) => {
    const sid = (opts && opts.headers && opts.headers['X-Fanout-Server']) || 'local';
    const d = DATA[sid] || DATA.local;
    let body = {};
    if(url === 'api/nodes') body = {nodes: [mkNode(d)], kinds: [], reality_sites: d.sni, cert_domains: d.certs, quick: [], public_ip: '', combos};
    else if(url === 'api/selfsteal') body = {enabled: false, services: [], cert_domains: d.certs};
    else if(url === 'api/subs') body = {subs: [], nodes: [], sub_ready: true};
    else if(url === 'api/warp') body = {nodes: []};
    else if(url === 'api/exits') body = {exits: [], rules: []};
    else if(url === 'api/users') body = {users: []};
    else if(url === 'api/jobs') body = [];
    else if(url === 'api/xusers') body = {users: [], sub_ready: true};
    else if(url === 'api/servers') body = {servers: [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}]};
    return {ok: true, status: 200, json: async () => body};
  };
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}];
  vm.runInContext('switchTab("subs", false)', ctx);
  ctx.srvCur = 'local';
  ctx.srvData = {nodes: 'local', subs: 'local', infra: 'local', system: 'local', selfsteal: 'local', warp: 'local'};
  ctx.nodesState = {nodes: [mkNode(DATA.local)], kinds: [], reality_sites: DATA.local.sni,
    cert_domains: DATA.local.certs, quick: [], public_ip: '', combos};
  ctx.renderNodes();
  // 切到子机：上一台的缓存清掉，不留在界面上等人点
  ctx.srvSwitch('ab12');
  assert(!ctx.nodesState.nodes.length, '切 VPS 后先清掉上一台的入站缓存');
  assert(el('#subs').innerHTML.includes('读取中'), '切 VPS 后用户列表先显示读取中，不显示上一台的用户');
  await flush(30);
  assert(ctx.nodesState.nodes.length === 1 && ctx.nodesState.nodes[0].tag === 'ab12-1', '切到子机后入站缓存换成子机的');
  assert(ctx.nodesState.cert_domains[0] === 'ab12.example.com', '证书域名也跟到新 VPS');
  // 添加用户：列子机的入站
  await ctx.openSubAdd();
  assert(el('#saFiles').innerHTML.includes('ab12-1'), '切到子机后「添加用户」列子机的入站');
  assert(!el('#saFiles').innerHTML.includes('local-1'), '切到子机后「添加用户」不列本机的入站');
  // 添加入站：证书 / Reality 伪装域名也是子机的
  await ctx.openNodeCreate();
  assert(el('#ncSNI').innerHTML.includes('ab12.site'), '切到子机后「添加入站」的伪装域名是子机的');
  // 刚切过去、预读还没回来就点：也是新 VPS 的（不拿上一台的凑数）
  ctx.srvSwitch('local');
  ctx.srvSwitch('ab12');
  await ctx.openSubAdd();
  assert(el('#saFiles').innerHTML.includes('ab12-1') && !el('#saFiles').innerHTML.includes('local-1'), '刚切过来马上点「添加用户」也按新 VPS 读一次');
  // 上一台的慢响应回来不能盖到新 VPS 上
  let release = null;
  ctx.srvCur = 'local';
  ctx.srvData = {nodes: 'local', subs: 'local', infra: 'local', system: 'local', selfsteal: 'local', warp: 'local'};
  ctx.fetch = async (url, opts) => {
    const sid = (opts && opts.headers && opts.headers['X-Fanout-Server']) || 'local';
    if(sid === 'local'){
      await new Promise(r => { release = r; });
      return {ok: true, status: 200, json: async () => ({nodes: [mkNode(DATA.local)], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: ''})};
    }
    return {ok: true, status: 200, json: async () => ({nodes: [mkNode(DATA.ab12)], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: ''})};
  };
  const pending = ctx.loadNodes(true);
  ctx.srvSwitch('ab12');
  await flush(20);
  release();
  await pending;
  await flush(10);
  assert(ctx.nodesState.nodes.length === 1 && ctx.nodesState.nodes[0].tag === 'ab12-1', '切走后上一台 VPS 的慢响应被丢掉，不覆盖新 VPS 的列表');
  // 切到一台离线的 VPS：列表写读取失败，不把上一台的内容留在原地
  ctx.fetch = async () => ({ok: false, status: 502, json: async () => ({error: '东京：连接失败'})});
  ctx.srvCur = 'local';
  ctx.srvData = {nodes: 'local', subs: 'local', infra: 'local', system: 'local', selfsteal: 'local', warp: 'local'};
  ctx.nodesState = {nodes: [mkNode(DATA.local)], kinds: [], reality_sites: [], cert_domains: [], quick: [], public_ip: ''};
  vm.runInContext('switchTab("nodes", false)', ctx);
  ctx.srvSwitch('ab12');
  await flush(20);
  assert(!el('#nodes').innerHTML.includes('local-1'), '切到离线的 VPS：不把上一台的入站留在列表里');
  assert(el('#nodes').innerHTML.includes('读取失败') && el('#nodes').innerHTML.includes('连接失败'), '切到离线的 VPS：列表位置写清读取失败的原因');
  assert(!ctx.nodesState.nodes.length, '离线 VPS 的入站是空的');
  // 入站读不到时不开空弹窗，直接说原因
  el('#nodecreate').classList.remove('open');
  el('#subadd').classList.remove('open');
  clearToast();
  await ctx.openNodeCreate();
  assert(!el('#nodecreate').classList.contains('open') && el('#toast').textContent.includes('读不到'), '离线 VPS 上点「添加入站」不开空弹窗，直接报读不到');
  clearToast();
  await ctx.openSubAdd();
  assert(!el('#subadd').classList.contains('open') && el('#toast').textContent.includes('读不到'), '离线 VPS 上点「添加用户」不开空表单，直接报读不到');
  // 出口 / 分流规则页同样：切走后先显示读取中，不留上一台的出口
  vm.runInContext('switchTab("tunnels", false)', ctx);
  vm.runInContext('srvClearView(); renderExits(); renderRules();', ctx);
  assert(el('#list').innerHTML.includes('读取中') && el('#rules').innerHTML.includes('读取中'), '切 VPS 后出口与分流规则先显示读取中');
  assert(el('#ecount').textContent === '' && el('#stopall').disabled === true, '读取中时出口计数清空、全部停止按钮不可点');
  ctx.fetch = realFetch;
  ctx.srvCur = 'local';
  ctx.srvData = {nodes: '', subs: '', infra: '', system: '', selfsteal: '', warp: ''};
  vm.runInContext('viewStale = false;', ctx);
}

// ---- v1.7.0 网页终端 ----
{
  assert(!webGo.includes('id="termBtn"') && !webGo.includes('id="termauth"') && webGo.includes('id="termView"'), '顶部没有终端按钮；没有验证弹窗（v1.7.17）；有全屏终端');
  assert(webGo.includes('{{JS4}}') && webGo.includes('{{JS5}}'), '终端与跨 VPS 用户脚本内联进页面');
  assert(!/https?:\/\/[^"']*xterm/.test(webGo + fs.readFileSync('web/term.js', 'utf8')), 'xterm 不走 CDN');
  assert(fs.existsSync('web/vendor/xterm.js') && fs.existsSync('web/vendor/addon-fit.js') && fs.existsSync('web/vendor/xterm.css'), 'xterm 与 fit 插件已内置');
  // WS 地址：同源、跟随 https → wss，带票据和尺寸
  ctx.location.href = 'https://panel.example.com/abc123/';
  const u = new URL(ctx.termWSURL(100, 30));
  assert(u.protocol === 'wss:' && u.host === 'panel.example.com' && u.pathname === '/abc123/api/term/ws', 'WS 地址同源且走 wss：' + u);
  assert(!u.searchParams.get('t') && u.searchParams.get('cols') === '100' && u.searchParams.get('rows') === '30', 'WS 地址带尺寸、不带票据');
  const pr = ctx.termProtocols('tk1');
  assert(pr[0] === 'fanout-term' && pr[1] === 't.tk1', '票据放在 WebSocket 子协议里');
  ctx.location.href = 'http://127.0.0.1:8899/x/#frag';
  assert(ctx.termWSURL(80, 24).startsWith('ws://127.0.0.1:8899/x/api/term/ws?'), 'http 下走 ws');
  // 控制消息
  assert(ctx.termCtlMsg('{"t":"idle"}') === '空闲超时', '空闲断开提示');
  assert(ctx.termCtlMsg('{"t":"exit"}') === '已退出', '退出提示');
  assert(ctx.termCtlMsg('{"t":"error","msg":"东京：终端已关闭"}') === '东京：终端已关闭', '错误原样显示');
  assert(ctx.termCtlMsg('garbage') === '' && ctx.termCtlMsg('{"t":"x"}') === '', '不认识的消息忽略');
  // v1.7.17：开终端不再验证，直接换票据（请求发给主面板、带目标 VPS、不带口令）
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true, info: {terminal: true}}];
  const realFetch = ctx.fetch;
  let posted = null;
  ctx.fetch = async (url, opts) => { if (!posted) posted = {url, opts}; return {ok: false, status: 403, json: async () => ({error: '东京 终端已关闭'})}; };
  clearToast();
  await ctx.openTermAuth('ab12');
  await flush(10);
  const body = JSON.parse(posted.opts.body);
  assert(posted.url === 'api/term/ticket' && !(posted.opts.headers || {})['X-Fanout-Server'], '票据请求发给主面板');
  assert(body.server === 'ab12' && !body.password && !body.code, '票据请求只带 VPS');
  assert(el('#toast').textContent === '东京 终端已关闭', '失败显示原因');
  assert(!el('#termauth').classList.contains('open'), '不再弹验证框');
  ctx.fetch = realFetch;
  // VPS 弹窗：终端按钮与本机开关
  const localRow = ctx.srvRowHTML({id: 'local', name: '本机', online: true, info: {terminal: true}});
  assert(localRow.includes('data-term="local"') && localRow.includes('data-termlocal="0"') && localRow.includes('关闭终端'), '本机行有终端按钮和关闭开关');
  const localOff = ctx.srvRowHTML({id: 'local', name: '本机', online: true, info: {terminal: false}});
  assert(!localOff.includes('data-term="local"') && localOff.includes('开启终端'), '本机终端关着：不给终端按钮，给开启');
  const remoteOff = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: {terminal: false, cpu: 1, mem: 2}});
  assert(!remoteOff.includes('data-term=') && !remoteOff.includes('data-termlocal') && !remoteOff.includes('终端关'), '子机终端关着：不给终端按钮，面板不能开');
  const remoteOn = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: {terminal: true}});
  assert(remoteOn.includes('data-term="ab12"'), '子机终端开着有终端按钮');
  const offline = ctx.srvRowHTML({id: 'ab12', name: '东京', online: false, info: {terminal: true}});
  assert(!offline.includes('data-term="ab12"'), '离线不给终端按钮');
  // v1.7.19：卡片显示当前走直连还是反向
  assert(ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, via: 'rev', info: {}}).includes('>反向<'), '卡片显示反向');
  assert(ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, via: 'direct', info: {}}).includes('>直连<'), '卡片显示直连');
  assert(!ctx.srvRowHTML({id: 'ab12', name: '东京', online: false, via: 'rev', info: {}}).includes('>反向<'), '离线不显示路径');
  assert(!ctx.srvRowHTML({id: 'local', name: '本机', online: true, via: 'direct', info: {}}).includes('>直连<'), '本机不显示路径');
  const rows = ctx.srvUrlRows(['https://p.example.com:2053', 'https://1.2.3.4:2053'], 'srvRevUrl');
  assert(rows.includes('value="https://p.example.com:2053" checked') && rows.includes('1.2.3.4'), '主面板地址默认全选');
  assert(!ctx.srvUrlRows(['https://x"><b>'], 'n').includes('"><b>'), '地址转义');
  const webGoRev = fs.readFileSync('web.go', 'utf8');
  assert(webGoRev.includes('id="srvrev"') && webGoRev.includes('id="seRev"') && webGoRev.includes('id="srvRevGen"') && webGoRev.includes('data-copy-id="srvRevCmd"'), '反向：生成命令 + 复制、修改里可开反向');
}

// ---- v1.7.5 终端断线续连 ----
{
  const socks = [];
  class FakeWS {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(d); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
    msg(d) { if (this.onmessage) this.onmessage({data: d}); }
    drop() { this.readyState = 3; if (this.onclose) this.onclose(); }
  }
  class FakeTerm {
    constructor() { this.cols = 80; this.rows = 24; this.out = []; this.resets = 0; }
    loadAddon() {} open() {} focus() {} dispose() {} onResize() {}
    write(d) { this.out.push(d); }
    reset() { this.resets++; }
    onData(fn) { this.dataFn = fn; }
  }
  const saved = new Map();
  const FA = {FitAddon: class { fit() {} }};
  Object.assign(ctx, {WebSocket: FakeWS, Terminal: FakeTerm, FitAddon: FA, TextEncoder,
    sessionStorage: {getItem: (k) => (saved.has(k) ? saved.get(k) : null), setItem: (k, v) => saved.set(k, String(v)), removeItem: (k) => saved.delete(k)}});
  Object.assign(win, {Terminal: FakeTerm, FitAddon: FA, innerWidth: 1000, addEventListener: () => {}, removeEventListener: () => {}});
  const state = () => el('#tvState').textContent;
  ctx.initTerm();
  const visible = docListeners.find(([t, fn]) => t === 'visibilitychange' && fn === ctx.termOnVisible);
  assert(visible, '监听回到前台');
  assert(ctx.termCtlMsg('{"t":"gone"}') === '已断开' && ctx.termCtlMsg('{"t":"taken"}') === '已断开', '会话没了显示已断开');
  assert(ctx.termCtlMsg('{"t":"hb"}') === '' && ctx.termCtlMsg('{"t":"sess","id":"x"}') === '', '心跳与令牌不显示');
  const rp = ctx.termResumeProtocols('R1');
  assert(rp[0] === 'fanout-term' && rp[1] === 'r.R1', '续连令牌放在子协议里');

  ctx.termTarget = 'ab12';
  await ctx.openTerm('tk9', '东京');
  await flush(5);
  assert(socks.length === 1 && socks[0].protos[1] === 't.tk9' && state() === '连接中', '首次用票据连');
  socks[0].open();
  socks[0].msg('{"t":"sess","id":"R1"}');
  clearToast();
  socks[0].msg('{"t":"hb"}');
  assert(state() === '' && el('#toast').textContent === '', '连上后无状态，心跳不打扰');
  assert(JSON.parse(saved.get('fanoutTerm')).token === 'R1', '令牌存进本标签页');
  socks[0].drop();
  assert(socks.length === 2 && socks[1].protos[1] === 'r.R1' && state() === '重连中', '断线自动带令牌续连，显示重连中');
  const term = ctx.termSess.term;
  socks[1].open();
  assert(term.resets === 0 && state() === '重连中', '续连握手成功：先不清屏，等第一帧');
  socks[1].msg(new Uint8Array([104, 105]).buffer);
  assert(term.resets === 1 && state() === '' && term.out.length === 1, '收到回放：清屏后写进终端');
  // 切到后台断了：不连，回前台马上连
  document.hidden = true;
  socks[1].drop();
  assert(socks.length === 2 && state() === '重连中', '后台不重连');
  document.hidden = false;
  visible[1]();
  assert(socks.length === 3 && socks[2].protos[1] === 'r.R1', '回到前台立即续连');
  // 连接僵了（一分钟没收到东西）：回前台也重连
  socks[2].open();
  ctx.termSess.lastRx = Date.now() - 120000;
  visible[1]();
  assert(socks.length === 4 && socks[2].onclose === null, '僵死连接被换掉');
  // 会话已不在
  socks[3].open();
  socks[3].msg('{"t":"gone"}');
  socks[3].drop();
  assert(socks.length === 4 && state() === '已断开' && !saved.has('fanoutTerm'), '会话没了：已断开，不再重连');

  // 点关闭：发 close 真关
  await ctx.openTerm('tk2', '东京');
  await flush(5);
  const s4 = socks[socks.length - 1];
  s4.open();
  s4.msg('{"t":"sess","id":"R2"}');
  ctx.termClose();
  assert(s4.sent.includes('{"t":"close"}') && !saved.has('fanoutTerm') && el('#termView').hidden === true, '关闭按钮发 close');
  const n = socks.length;
  s4.drop();
  assert(socks.length === n, '关了不重连');

  // 重连途中点关闭：另开一条去关
  await ctx.openTerm('tk3', '东京');
  await flush(5);
  const s5 = socks[socks.length - 1];
  s5.open();
  s5.msg('{"t":"sess","id":"R3"}');
  document.hidden = true;
  s5.drop();
  ctx.termClose();
  document.hidden = false;
  const k = socks[socks.length - 1];
  assert(k.protos[1] === 'r.R3', '断线时关闭也带令牌去关');
  k.open();
  assert(k.sent.includes('{"t":"close"}'), '关闭连接发 close');

  // 老子机（不发令牌）：断了就断，不重连
  await ctx.openTerm('tk4', '东京');
  await flush(5);
  const s7 = socks[socks.length - 1];
  s7.open();
  s7.drop();
  assert(socks[socks.length - 1] === s7 && state() === '已断开', '没令牌：断开不重连');
  ctx.termClose();

  // 页面被回收重新加载：接回原会话
  saved.set('fanoutTerm', JSON.stringify({server: 'ab12', name: '东京', token: 'R9'}));
  ctx.termResumeSaved();
  await flush(5);
  const s8 = socks[socks.length - 1];
  assert(s8.protos[1] === 'r.R9' && state() === '重连中' && el('#termView').hidden === false, '刷新后带令牌接回');
  ctx.termClose();

  // v1.7.13：续连握手成功但一帧没收到就断（子机一时连不上）：不清屏，退避照常加长
  await ctx.openTerm('tk5', '东京');
  await flush(5);
  const s9 = socks[socks.length - 1];
  s9.open();
  s9.msg('{"t":"sess","id":"R5"}');
  s9.msg(new Uint8Array([111, 107]).buffer);
  const t9 = ctx.termSess.term;
  s9.drop();
  let w = s9;
  for(let i = 0; i < 3; i++){
    await new Promise(r => setTimeout(r, 2100));
    w = socks[socks.length - 1];
    w.open();
    w.drop();
  }
  assert(t9.resets === 0 && ctx.termSess.tries === 4 && state() === '重连中', '握手后立即断：不清屏，重试次数累加');
  await new Promise(r => setTimeout(r, 4100));
  w = socks[socks.length - 1];
  assert(w.protos[1] === 'r.R5' && ctx.termSess.tries === 4, '仍带令牌续连，退避加长');
  w.open();
  w.msg('{"t":"hb"}');
  assert(ctx.termSess.tries === 0 && t9.resets === 1 && state() === '', '收到第一帧才算连上');
  // 续连回 gone：不清屏，显示已断开
  w.drop();
  await new Promise(r => setTimeout(r, 600));
  const g2 = socks[socks.length - 1];
  g2.open();
  g2.msg('{"t":"gone"}');
  g2.drop();
  assert(t9.resets === 1 && state() === '已断开', '续连回 gone：不清屏，已断开');
  ctx.termClose();

  // v1.7.24：续连时对面刚重启过（gone + new）：同一标签换票据开新会话，旧输出留着
  {
    const rf = ctx.fetch;
    let tReq = null;
    ctx.fetch = async (url, opts) => {
      if (String(url).includes('api/term/ticket')) { tReq = JSON.parse(opts.body); return {ok: true, status: 200, json: async () => ({ticket: 'TK-N'})}; }
      return {ok: true, status: 200, json: async () => ({})};
    };
    await ctx.openTerm('tk6', '东京', null, {mode: 'term', server: 'ab12'});
    await flush(5);
    const a = socks[socks.length - 1];
    const sx = ctx.termSess;
    a.open();
    a.msg('{"t":"sess","id":"R6"}');
    a.msg(new Uint8Array([97]).buffer);
    a.drop();
    const b = socks[socks.length - 1];
    assert(b.protos[1] === 'r.R6' && state() === '重连中', '被控重启：先带令牌续连');
    b.open();
    b.msg('{"t":"gone","new":true}');
    await flush(10);
    const c = socks[socks.length - 1];
    assert(tReq && tReq.server === 'ab12' && c.protos[1] === 't.TK-N', '刚重启回 gone+new：换新票据开新会话');
    assert(ctx.termSess === sx && ctx.termTabs.includes(sx) && state() === '重连中' && !sx.over, '同一个标签，显示重连中');
    c.open();
    c.msg('{"t":"sess","id":"R7"}');
    c.msg(new Uint8Array([98]).buffer);
    assert(sx.token === 'R7' && state() === '' && sx.term.resets === 0, '新会话连上：不清屏，令牌换新');
    // 不是刚重启（没有 new）：仍然已断开
    c.drop();
    const d2 = socks[socks.length - 1];
    d2.open();
    d2.msg('{"t":"gone"}');
    d2.drop();
    assert(state() === '已断开' && socks[socks.length - 1] === d2, '普通 gone 不自动开新会话');
    ctx.termClose();
    ctx.fetch = rf;
  }
}

// ---- v1.7.6 终端快捷键栏 / 复制 / 粘贴 / 软键盘 ----
{
  const socks = [];
  class FakeWS {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(typeof d === 'string' ? d : new TextDecoder().decode(d)); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
  }
  class FakeTerm {
    constructor() { this.cols = 80; this.rows = 24; this.modes = {applicationCursorKeysMode: false}; this.sel = ''; this.pasted = []; this.blurred = 0;
      const lines = ['root@vps:~# ls', 'a'.repeat(80), 'bcd', 'end', '', ''];
      this.buffer = {active: {length: lines.length, getLine: (i) => ({isWrapped: i === 2, translateToString: (trim) => trim ? lines[i].trimEnd() : lines[i]})}};
    }
    loadAddon() {} open() {} focus() {} dispose() {} onResize() {} write() {} reset() {}
    blur() { this.blurred++; }
    onData(fn) { this.dataFn = fn; }
    attachCustomKeyEventHandler(fn) { this.keyFn = fn; }
    hasSelection() { return !!this.sel; }
    getSelection() { return this.sel; }
    clearSelection() { this.sel = ''; }
    paste(t) { this.pasted.push(t); this.dataFn(t); }
  }
  Object.assign(ctx, {WebSocket: FakeWS, Terminal: FakeTerm, TextEncoder});
  Object.assign(win, {Terminal: FakeTerm});

  // 栏的内容与顺序（对齐 CloudSSH 默认）
  const bar = ctx.termBarHTML();
  const labels = [...bar.matchAll(/>([^<]*)<\/button>/g)].map(m => m[1]);
  assert(labels.join(' ') === 'Esc Tab Ctrl Alt 复制 粘贴 常用命令 ← ↑ ↓ → Home End PgUp PgDn / - _ | ~', '快捷键栏按 CloudSSH 默认顺序：' + labels.join(' '));
  assert(!bar.includes('onclick') && !bar.includes('style='), '快捷键栏没有内联事件 / 样式（CSP）');
  const webGo = fs.readFileSync('web.go', 'utf8');
  assert(webGo.includes('id="termKeys"') && webGo.includes('id="termCopy"') && webGo.includes('id="tcText" readonly') && webGo.includes('id="termPaste"'), '终端页有快捷键栏、复制视图、粘贴框');
  assert(webGo.includes('interactive-widget=resizes-content'), 'viewport 让软键盘压缩页面');

  // 序列
  assert(ctx.termKeySeq('up', false, null) === '\x1b[A' && ctx.termKeySeq('up', true, null) === '\x1bOA', '方向键随 application cursor mode');
  assert(ctx.termKeySeq('home', true, null) === '\x1bOH' && ctx.termKeySeq('end', false, null) === '\x1b[F', 'Home / End');
  assert(ctx.termKeySeq('pgup', false, null) === '\x1b[5~' && ctx.termKeySeq('pgdn', true, null) === '\x1b[6~', 'PgUp / PgDn');
  assert(ctx.termKeySeq('left', true, 'ctrl') === '\x1b[1;5D' && ctx.termKeySeq('right', false, 'alt') === '\x1b[1;3C', 'Ctrl / Alt + 方向');
  assert(ctx.termKeySeq('pgup', false, 'ctrl') === '\x1b[5;5~', 'Ctrl + PgUp');
  assert(ctx.termKeySeq('escape', false, null) === '\x1b' && ctx.termKeySeq('escape', false, 'alt') === '\x1b\x1b' && ctx.termKeySeq('tab', false, null) === '\t', 'Esc / Tab');
  const AM = (d, m) => ctx.termApplyMod(d, m).data;
  assert(AM('c', 'ctrl') === '\x03' && AM('D', 'ctrl') === '\x04' && AM('[', 'ctrl') === '\x1b', 'Ctrl + 字母');
  assert(AM(' ', 'ctrl') === '\x00' && AM('_', 'ctrl') === '\x1f' && AM('/', 'ctrl') === '/' && AM('?', 'ctrl') === '\x7f' && AM('|', 'ctrl') === '|', 'Ctrl + 空格 / 符号（同 CloudSSH：/ 原样，? = DEL）');
  assert(AM('b', 'alt') === '\x1bb' && AM('ls', 'alt') === '\x1bls', 'Alt 加 ESC 前缀');
  const cw = ctx.termApplyMod('hello', 'ctrl'), cn = ctx.termApplyMod('c', null);
  assert(cw.data === 'hello' && cw.consumed === true && cn.data === 'c' && cn.consumed === false, '同 CloudSSH：Ctrl 锁着来整段词原样发但用掉锁定；没锁不改');
  assert(ctx.termIsReport('\x1b[I') && ctx.termIsReport('\x1b[O') && !ctx.termIsReport('\x1b[<0;1;1M') && !ctx.termIsReport('\x1b[A'), '只认焦点上报（同 CloudSSH）');
  assert(ctx.termTaDiff('ab', 'ab，') === '，' && ctx.termTaDiff('abc', 'abx') === '\x7fx' && ctx.termTaDiff('a', 'a') === '', 'iOS keyup 兜底的 textarea 差异（同 CloudSSH diffTextareaInput）');
  assert(ctx.termIsIOS({userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)', maxTouchPoints: 5}) &&
    ctx.termIsIOS({userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', platform: 'MacIntel', maxTouchPoints: 5}) &&
    !ctx.termIsIOS({userAgent: 'Mozilla/5.0 (Linux; Android 14; 23127PN0CC)', platform: 'Linux armv8l', maxTouchPoints: 5}) &&
    !ctx.termIsIOS({userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', platform: 'MacIntel', maxTouchPoints: 0}), '识别 iOS / iPadOS（同 CloudSSH isIOSLike），安卓不算');

  // 连上终端后按键
  await ctx.openTerm('tkb', '东京');
  await flush(5);
  const ws = socks[socks.length - 1];
  ws.open();
  const s = ctx.termSess, term = s.term;
  const last = () => ws.sent[ws.sent.length - 1];
  ctx.termPress('ctrl');
  assert(s.mod === 'ctrl', 'Ctrl 锁定');
  term.dataFn('c');
  assert(last() === '\x03' && s.mod === null, 'Ctrl 再软键盘输入 c → \\x03，锁定用完熄灭');
  ctx.termPress('ctrl'); ctx.termPress('ctrl');
  assert(s.mod === null, '再按一次 Ctrl 取消');
  ctx.termPress('alt'); ctx.termPress('ctrl');
  assert(s.mod === 'ctrl', 'Alt 后按 Ctrl 换成 Ctrl');
  ctx.termPress('up');
  assert(last() === '\x1b[1;5A' && s.mod === null, 'Ctrl + ↑');
  term.modes.applicationCursorKeysMode = true;
  ctx.termPress('down');
  assert(last() === '\x1bOB', 'vim / less 里方向键用 \\x1bO');
  term.modes.applicationCursorKeysMode = false;
  ctx.termPress('left');
  assert(last() === '\x1b[D', '普通模式 ←');
  ctx.termPress('|'); ctx.termPress('~');
  assert(ws.sent.slice(-2).join('') === '|~', '符号键原样发');
  ctx.termPress('ctrl'); term.dataFn('\x1b[I');
  assert(last() === '\x1b[I' && s.mod === 'ctrl', '焦点上报不吃掉 Ctrl');
  ctx.termPress('ctrl');
  // v1.7.25：「收起键盘」换成「常用命令」
  {
    const cm = el('#termCmds');
    cm.hidden = true;
    ctx.termPress('cmds');
    assert(cm.hidden === false && term.blurred === 0, '常用命令：打开弹窗，不收键盘');
    const items = ctx.termCmdItems(false);
    const names = items.map(x => x[1]);
    assert(['切换root', '系统更新', '查看CPU', '查看内存', '磁盘', '公网IP', 'sing-box状态', '清屏'].every(n => names.includes(n)) && items.length >= 10 && items.length <= 15, '内置常用命令：' + names.join(' '));
    assert(!names.includes('发送加入命令'), '普通终端没有「发送加入命令」');
    const upd = items.find(x => x[1] === '系统更新')[2];
    assert(['apt-get', 'dnf', 'yum', 'apk', 'pacman', 'id -u'].every(k => upd.includes(k)) && !/[\r\n]/.test(upd), '系统更新识别各发行版、非 root 才 sudo、一行');
    assert(el('#tcmList').innerHTML.includes('data-tcm="b:root"') && !el('#tcmList').innerHTML.includes('onclick'), '弹窗列表渲染（无内联事件）');
    ctx.termPress('alt');
    const n1 = ws.sent.length;
    ctx.termCmdTap('b:mem');
    assert(ws.sent.length === n1 + 1 && last() === 'free -h\r' && s.mod === null && cm.hidden === true, '点命令：整条 + 回车发出去，Alt 锁定不套上，弹窗收起');
    ctx.termPress('cmds');
    ctx.termPress('cmds');
    assert(cm.hidden === true, '再点常用命令收起');
    // 自己加：存面板，执行
    responses['api/term/cmds'] = {hide: ['cpu'], cmds: [{name: '看负载', cmd: 'uptime'}]};
    ctx.termPress('cmds');
    el('#tcmName').value = '看负载'; el('#tcmCmd').value = 'uptime\n';
    assert(ctx.termCmdAdd() === true, '添加自定义命令');
    await flush(5);
    const it2 = ctx.termCmdItems(false);
    assert(it2.some(x => x[0] === 'c:0' && x[1] === '看负载' && x[2] === 'uptime') && !it2.some(x => x[0] === 'b:cpu'), '自定义命令出现，隐藏的内置不显示');
    assert(ctx.termCmdItems(true).some(x => x[0] === 'b:cpu' && x[3] === true), '编辑模式里能看到已隐藏的内置');
    ctx.termCmdTap('c:0');
    assert(last() === 'uptime\r', '执行自定义命令');
    ctx.termPress('cmds');
    el('#tcmEdit').onclick();
    responses['api/term/cmds'] = {hide: ['cpu'], cmds: []};
    ctx.termCmdTap('c:0');
    await flush(5);
    assert(!ctx.termCmdItems(false).some(x => x[0] === 'c:0'), '编辑模式点 ✕ 删除自定义命令');
    ctx.termCmdsClose();
    // v1.7.26：「更新脚本」在「系统更新」正上方，一条命令更新全部；地址可在编辑里改（存面板 sb_url）
    {
      const nm = ctx.termCmdItems(false).map(x => x[1]);
      assert(nm.indexOf('更新脚本') >= 0 && nm.indexOf('更新脚本') === nm.indexOf('系统更新') - 1, '更新脚本紧挨在系统更新上面：' + nm.join(' '));
      const sbc = ctx.termCmdItems(false).find(x => x[0] === 'b:sbup')[2];
      assert(sbc.includes("U='" + ctx.TERM_SB_URL + "'") && sbc.includes('update-all --url "$U"') && sbc.includes('grep -q sb_update_all /etc/sing-box/sb.sh') &&
        sbc.includes('curl -fsSL "$U" -o "$F"') && sbc.includes('grep -q sb_update_all "$F"') && sbc.includes('FANOUT_TERM_UNIT="$FANOUT_TERM_UNIT"') && sbc.includes('id -u') && !/[\r\n]/.test(sbc),
        '更新脚本：本机 sb 认得 update-all 就用，否则从地址下载再跑；带上终端标记、非 root 才 sudo、一行');
      assert(spawnSync('bash', ['-n', '-c', sbc]).status === 0, '更新脚本命令 bash -n 通过');
      ctx.termPress('cmds');
      ctx.termCmdTap('b:sbup');
      assert(last() === sbc + '\r' && el('#termCmds').hidden === true, '点更新脚本：命令 + 回车发出去');
      ctx.termPress('cmds');
      el('#tcmEdit').onclick();
      assert(el('#tcmList').innerHTML.includes('更新脚本 ✎'), '编辑模式里更新脚本带 ✎');
      const n2 = ws.sent.length;
      ctx.termCmdTap('b:sbup');
      assert(el('#tcmUrl').hidden === false && el('#tcmUrlIn').value === '' && ws.sent.length === n2, '编辑里点更新脚本：打开地址框（空 = 默认），不执行');
      clearToast();
      el('#tcmUrlIn').value = "https://x.com/a.sh; rm -rf /";
      assert(ctx.termSbUrlSave() === false && el('#toast').textContent.includes('https://') && el('#tcmUrl').hidden === false, '坏地址拒绝');
      for (const b of ["https://x.com/a'b", 'http://x.com/a', 'https://x.com/$(id)', 'https://x.com/a b', 'https://x.com/`id`']) assert(!ctx.termSbUrlOK(b), '前端拒绝 ' + b);
      const myu = 'https://example.com/fork/jiao/sing-box-08.sh';
      el('#tcmUrlIn').value = ' ' + myu + ' ';
      responses['api/term/cmds'] = {hide: ['cpu'], cmds: [], sb_url: myu};
      assert(ctx.termSbUrlSave() === true && el('#tcmUrl').hidden === true, '好地址保存');
      await flush(40);
      assert(ctx.termCmdsData.sb_url === myu && JSON.parse(localStorage.getItem('fanout.termcmds')).sb_url === myu, '地址存进面板与本地缓存');
      const sb2 = ctx.termCmdItems(false).find(x => x[0] === 'b:sbup')[2];
      assert(sb2.includes("U='" + myu + "'") && !sb2.includes(ctx.TERM_SB_URL), '命令改用自定义地址（下载与 --url 同一个）');
      ctx.termCmdTap('b:sbup');
      assert(el('#tcmUrlIn').value === myu, '再打开显示当前地址');
      responses['api/term/cmds'] = {hide: ['cpu', 'sbup'], cmds: [], sb_url: myu};
      ctx.termSbUrlHide();
      await flush(40);
      assert(!ctx.termCmdItems(false).some(x => x[0] === 'b:sbup') && ctx.termCmdItems(true).some(x => x[0] === 'b:sbup' && x[3] === true), '地址框里可隐藏更新脚本');
      // 恢复默认：清空保存
      ctx.termCmdTap('b:sbup');
      el('#tcmUrlIn').value = '';
      responses['api/term/cmds'] = {hide: ['cpu'], cmds: [], sb_url: ''};
      ctx.termSbUrlSave();
      await flush(40);
      assert(ctx.termCmdsData.sb_url === '' && ctx.termCmdItems(false).find(x => x[0] === 'b:sbup')[2] === sbc, '清空 = 默认地址');
      // 面板返回坏地址（手改文件）也不进命令
      assert(ctx.termCmdsNorm({hide: [], cmds: [], sb_url: "https://x.com/';id;'"}).sb_url === '', '坏地址不进命令');
      ctx.termCmdsClose();
    }
    delete responses['api/term/cmds'];
  }

  // 复制：有选区直接复制（clipboard 接口可用）
  const realNav = ctx.navigator;
  let wrote = null;
  ctx.navigator = {clipboard: {writeText: async (t) => { wrote = t; }, readText: async () => 'echo hi\n'}};
  win.isSecureContext = true;
  term.sel = 'hello world';
  clearToast();
  await ctx.termCopyAction();
  assert(wrote === 'hello world' && el('#toast').textContent === '已复制' && term.sel === '', '有选区：复制选区并清掉');
  // Ctrl+Shift+C
  term.sel = 'abc';
  let prevented = false;
  const r = term.keyFn({type: 'keydown', ctrlKey: true, shiftKey: true, altKey: false, key: 'C', preventDefault: () => { prevented = true; }});
  await flush(2);
  assert(r === false && prevented && wrote === 'abc', 'Ctrl+Shift+C 复制选区');
  assert(term.keyFn({type: 'keydown', ctrlKey: true, shiftKey: false, key: 'c'}) === true, 'Ctrl+C 仍交给终端（中断）');
  term.sel = '';
  // 没选区：打开纯文本视图
  el('#termCopy').hidden = true;
  await ctx.termCopyAction();
  assert(el('#termCopy').hidden === false, '没选区：打开纯文本复制视图');
  assert(el('#tcText').value === 'root@vps:~# ls\n' + 'a'.repeat(80) + 'bcd\nend', '缓冲区转文本：软换行接回、末尾空行去掉');
  wrote = null;
  await ctx.termCopyAll();
  assert(wrote === el('#tcText').value || wrote === 'root@vps:~# ls\n' + 'a'.repeat(80) + 'bcd\nend', '全部复制');
  assert(el('#termCopy').hidden === true, '复制后关掉视图');
  // 复制选中
  ctx.termOpenCopy();
  Object.assign(el('#tcText'), {selectionStart: 0, selectionEnd: 4});
  await ctx.termCopyPicked();
  assert(wrote === 'root', '复制选中的那段');

  // http 下没有 clipboard：execCommand 兜底
  ctx.navigator = {};
  let execd = null;
  document.execCommand = (c) => { execd = c; return true; };
  document.body.appendChild = () => {};
  const tmp = new El('tmp'); tmp.setAttribute = () => {}; tmp.focus = () => {}; tmp.select = () => {}; tmp.setSelectionRange = () => {}; tmp.remove = () => {};
  const realCreate = document.createElement;
  document.createElement = () => tmp;
  const ok = await ctx.termCopyText('xyz');
  assert(ok === true && execd === 'copy' && tmp.value === 'xyz', '没有剪贴板接口：走 execCommand(copy)');
  // writeText 被拒也兜底
  ctx.navigator = {clipboard: {writeText: async () => { throw new Error('denied'); }}};
  execd = null;
  assert(await ctx.termCopyText('q') === true && execd === 'copy', 'writeText 被拒：走 execCommand');
  document.execCommand = () => false;
  assert(await ctx.termCopyText('q') === false, '兜底也失败：报失败');
  document.createElement = realCreate;
  delete document.execCommand;

  // 粘贴：能读剪贴板就 term.paste；读不了弹输入框
  ctx.navigator = {clipboard: {readText: async () => 'ls -la'}};
  ctx.termPress('ctrl');
  await ctx.termPaste();
  assert(term.pasted[term.pasted.length - 1] === 'ls -la' && last() === 'ls -la' && s.mod === null, '粘贴走 term.paste，不被 Ctrl 改写');
  ctx.navigator = {};
  el('#termPaste').hidden = true;
  await ctx.termPaste();
  assert(el('#termPaste').hidden === false, '读不到剪贴板：弹粘贴框');
  el('#tpText').value = 'uptime';
  ctx.termPasteSend();
  assert(last() === 'uptime' && el('#termPaste').hidden === true, '粘贴框发送');
  ctx.navigator = realNav;

  // 软键盘：终端缩到可视区，快捷键栏在键盘上方
  const tv = el('#termView');
  const vvl = [];
  win.visualViewport = {height: 800, offsetTop: 0, addEventListener: (t, fn) => vvl.push(t), removeEventListener: () => {}};
  ctx.termVVMax = 0;
  ctx.termFitView();
  assert(tv.style.height === '' && tv.style.top === '' && !tv.classList.contains('kbd'), '没键盘：不写死高度，交给 CSS 铺满整屏（v1.7.9）');
  win.visualViewport.height = 450; win.visualViewport.offsetTop = 60;
  ctx.termOnViewport();
  assert(tv.style.height === '450px' && tv.style.top === '60px' && tv.style.bottom === 'auto' && tv.classList.contains('kbd'), '键盘弹出：高度 = 可视区，顶部跟随 offsetTop');
  win.visualViewport.height = 800; win.visualViewport.offsetTop = 0;
  ctx.termOnViewport();
  assert(tv.style.height === '' && tv.style.top === '' && tv.style.bottom === '' && !tv.classList.contains('kbd'), '键盘收起：清掉内联高度，恢复全屏');
  ctx.termWatchViewport(true);
  assert(vvl.includes('resize') && vvl.includes('scroll'), '监听 visualViewport resize / scroll');
  ctx.termWatchViewport(false);
  delete win.visualViewport;

  ctx.termClose();
  assert(el('#termCopy').hidden === true && el('#termPaste').hidden === true, '关终端时收起复制 / 粘贴视图');
}

// ---- v1.7.8 手机触摸滚动 / 快捷键栏逐键核对 / 软键盘 Ctrl ----
{
  const socks = [];
  class FakeWS {
    constructor(url, protos) { this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(typeof d === 'string' ? d : new TextDecoder().decode(d)); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
  }
  const wheels = [];
  class FakeWheel { constructor(t, o) { this.type = t; Object.assign(this, o); } }
  class FakeTerm {
    constructor() {
      this.cols = 80; this.rows = 24; this.blurred = 0; this.focused = 0; this.pasted = []; this.sel = '';
      this.modes = {applicationCursorKeysMode: false, mouseTrackingMode: 'none'};
      this.buffer = {active: {type: 'normal', viewportY: 500, baseY: 500, length: 524, getLine: () => null}};
      this.scrolled = [];
      this._core = {_renderService: {dimensions: {css: {cell: {height: 15}}}}};
      this.taL = {};
      this.taA = {};
      this.textarea = {value: '', addEventListener: (t, fn) => { this.taL[t] = fn; }, removeEventListener: (t) => { delete this.taL[t]; },
        setAttribute: (k, v) => { this.taA[k] = v; }};
      const screen = {dispatchEvent: (ev) => { wheels.push(ev); return true; }};
      this.element = {querySelector: (q) => q === '.xterm-screen' ? screen : null};
    }
    scrollLines(n) {
      this.scrolled.push(n);
      const b = this.buffer.active;
      b.viewportY = Math.max(0, Math.min(b.baseY, b.viewportY + n));
    }
    loadAddon() {} open() {} dispose() {} onResize() {} write() {} reset() {}
    focus() { this.focused++; }
    blur() { this.blurred++; }
    onData(fn) { this.dataFn = fn; }
    attachCustomKeyEventHandler(fn) { this.keyFn = fn; }
    hasSelection() { return !!this.sel; }
    getSelection() { return this.sel; }
    clearSelection() { this.sel = ''; }
    paste(t) { this.pasted.push(t); this.dataFn(t); }
  }
  let T = 1000;
  const rafQ = [];
  Object.assign(ctx, {WebSocket: FakeWS, Terminal: FakeTerm, TextEncoder, WheelEvent: FakeWheel,
    performance: {now: () => T},
    requestAnimationFrame: (fn) => { rafQ.push(fn); return rafQ.length; },
    cancelAnimationFrame: (id) => { if (rafQ[id - 1]) rafQ[id - 1] = null; }});
  Object.assign(win, {Terminal: FakeTerm});
  const runRaf = (max = 500) => { let n = 0; while (n < max) { const i = rafQ.findIndex(f => f); if (i < 0) break; const f = rafQ[i]; rafQ[i] = null; T += 16; f(); n++; } return n; };

  // ---- 纯计算 ----
  let r = ctx.termTouchLines(0, 7, 15);
  assert(r.lines === 0 && r.acc === 7, '触摸：不足一行的位移留着');
  r = ctx.termTouchLines(r.acc, 9, 15);
  assert(r.lines === 1 && r.acc === 1, '触摸：小数累加够一行就滚一行（7+9=16 → 1 行余 1）');
  r = ctx.termTouchLines(0, -46, 15);
  assert(r.lines === -3 && r.acc === -1, '触摸：往下拉是负行数，余数同号');
  let acc = 0, total = 0;
  for (let i = 0; i < 30; i++) { const x = ctx.termTouchLines(acc, 3, 15); acc = x.acc; total += x.lines; }
  assert(total === 6, '触摸：慢慢滑 30×3px = 90px = 6 行，一点不丢（' + total + '）');
  assert(ctx.termTouchVelocity([{y: 300, t: 0}, {y: 250, t: 50}, {y: 200, t: 100}], 100) === 1, '松手速度：100px / 100ms = 1px/ms（往上推为正）');
  assert(ctx.termTouchVelocity([{y: 300, t: 0}, {y: 200, t: 100}], 400) === 0, '停住再松手：没有惯性');
  assert(ctx.termTouchVelocity([{y: 0, t: 0}, {y: 2000, t: 10}], 10) === -8, '速度封顶');
  assert(Math.abs(ctx.termFlingDecay(1, 16) - 0.95) < 1e-9 && ctx.termFlingDecay(1, 160) < 0.6, '惯性按时间衰减');
  assert(ctx.termCellHeight({_core: {_renderService: {dimensions: {css: {cell: {height: 17}}}}}}) === 17, '行高取 xterm 实际 cell 高');
  assert(ctx.termCellHeight({options: {fontSize: 10}}) === 12, '取不到时按字号估');

  await ctx.openTerm('tk8', '东京');
  await flush(5);
  const ws = socks[socks.length - 1];
  ws.open();
  const s = ctx.termSess, term = s.term;
  const sent = () => ws.sent.slice();
  const last = () => ws.sent[ws.sent.length - 1];
  const tch = (id, x, y) => ({identifier: id, clientX: x, clientY: y});
  const ev = (type, touches, changed) => {
    const e = {type, touches, changedTouches: changed || touches, cancelable: true, prevented: false, stopped: false};
    e.preventDefault = () => { e.prevented = true; };
    e.stopPropagation = () => { e.stopped = true; };
    return e;
  };

  // ---- 点按：不滚、不拦，照旧聚焦 / 弹键盘 ----
  term.scrolled = [];
  let e = ev('touchstart', [tch(1, 100, 300)]);
  ctx.termTouchStart(s, e);
  assert(e.stopped && !e.prevented, 'touchstart：挡住 xterm 自带滚动，但不 preventDefault（点按仍能聚焦）');
  e = ev('touchmove', [tch(1, 103, 304)]); ctx.termTouchMove(s, e);
  assert(e.prevented && term.scrolled.length === 0, '抖动不到 10px：不滚，但页面也不跟着动');
  e = ev('touchend', [], [tch(1, 103, 304)]); ctx.termTouchEnd(s, e);
  assert(!e.prevented && term.scrolled.length === 0 && !s.touch && !s.fling, '点按：touchend 不拦（合成点击聚焦终端）、无惯性');

  // ---- 滑动 1:1：往下拉看历史 ----
  term.buffer.active.viewportY = 500; term.scrolled = [];
  T = 2000;
  ctx.termTouchStart(s, ev('touchstart', [tch(1, 100, 100)]));
  for (let i = 1; i <= 10; i++) { T += 16; ctx.termTouchMove(s, ev('touchmove', [tch(1, 100, 100 + i * 12)])); }
  const moved = term.scrolled.reduce((a, b) => a + b, 0);
  assert(moved === -8, '手指下拉 120px = 8 行（15px 行高），1:1 跟手（' + moved + '）');
  T += 200; // 停住
  e = ev('touchend', [], [tch(1, 100, 220)]); ctx.termTouchEnd(s, e);
  assert(e.prevented && !s.fling, '滑过：touchend 拦掉合成点击（不弹键盘）；停住再松手不惯性');

  // ---- 惯性：快速上推，逐帧减速直到停 / 到底 ----
  term.buffer.active.viewportY = 0; term.scrolled = []; rafQ.length = 0;
  T = 5000;
  ctx.termTouchStart(s, ev('touchstart', [tch(2, 100, 600)]));
  for (let i = 1; i <= 6; i++) { T += 10; ctx.termTouchMove(s, ev('touchmove', [tch(2, 100, 600 - i * 30)])); }
  const during = term.scrolled.reduce((a, b) => a + b, 0);
  ctx.termTouchEnd(s, ev('touchend', [], [tch(2, 100, 420)]));
  assert(!!s.fling, '快速松手：开始惯性');
  const frames = runRaf();
  const after = term.scrolled.reduce((a, b) => a + b, 0);
  assert(after > during && !s.fling && frames > 3 && frames < 500, '惯性继续滚（' + during + ' → ' + after + ' 行，' + frames + ' 帧）并最终停下');
  // 到底就停
  term.buffer.active.viewportY = 498; term.scrolled = []; rafQ.length = 0;
  ctx.termFlingStart(s, 5, 0, 15);
  const f2 = runRaf();
  assert(term.buffer.active.viewportY === 500 && !s.fling && f2 < 10, '惯性到底立刻停（' + f2 + ' 帧）');
  // 新的触摸打断惯性，且这一下不算点按
  rafQ.length = 0;
  ctx.termFlingStart(s, 3, 0, 15);
  term.buffer.active.viewportY = 100;
  ctx.termTouchStart(s, ev('touchstart', [tch(3, 50, 50)]));
  assert(!s.fling && rafQ.every(f => !f), '按住屏幕：惯性立刻停');
  e = ev('touchend', [], [tch(3, 50, 50)]); ctx.termTouchEnd(s, e);
  assert(e.prevented, '用来停惯性的那一下不弹键盘');

  // ---- 滑动 / 惯性期间 visualViewport 变化：推迟到手势结束再重排 ----
  const tv = el('#termView');
  win.visualViewport = {height: 800, offsetTop: 0, addEventListener: () => {}, removeEventListener: () => {}};
  ctx.termVVMax = 0;
  ctx.termOnViewport();
  let fits = 0; s.fit = {fit: () => { fits++; }, proposeDimensions: () => ({cols: 80, rows: 30})};
  ctx.termTouchStart(s, ev('touchstart', [tch(4, 10, 400)]));
  win.visualViewport.offsetTop = 40; win.visualViewport.height = 500;
  ctx.termOnViewport();
  assert(tv.style.top === '' && tv.style.height === '' && s.vvDirty && fits === 0, '手指按着时 viewport 变化：先不挪、不 fit');
  ctx.termTouchEnd(s, ev('touchend', [], [tch(4, 10, 400)]));
  assert(tv.style.top === '40px' && tv.style.height === '500px' && !s.vvDirty && fits === 1, '手势结束：补一次重排 + fit');
  s.fit.proposeDimensions = () => ({cols: term.cols, rows: term.rows});
  ctx.termOnViewport();
  assert(fits === 1, '行列没变：不再 fit（不打断滚动位置）');
  delete win.visualViewport;

  // ---- 备用屏 / 鼠标模式 ----
  term.buffer.active.type = 'alternate'; term.scrolled = []; wheels.length = 0;
  assert(ctx.termScrollMode(term) === 'none' && ctx.termScrollBy(s, 3) === false && term.scrolled.length === 0 && wheels.length === 0, '备用屏（less / vim）没开鼠标：不滚也不发键');
  term.modes.mouseTrackingMode = 'vt200';
  assert(ctx.termScrollMode(term) === 'mouse', '开了鼠标上报：走滚轮');
  ctx.termScrollBy(s, -2, {x: 30, y: 40});
  assert(wheels.length === 2 && wheels.every(w => w.type === 'wheel' && w.deltaY === -1 && w.deltaMode === 1 && w.clientX === 30 && w.bubbles), '鼠标模式：每行发一次滚轮事件给 xterm（由它编码上报）');
  term.modes.mouseTrackingMode = 'none'; term.buffer.active.type = 'normal';

  // ---- 快捷键栏逐键（同 CloudSSH：click 处理，发完 / 切换修饰键后聚焦终端）----
  const tap = (k) => ctx.termPress(k);
  const seqs = {
    escape: ['\x1b', '\x1b', '\x1b', '\x1b\x1b'],
    tab: ['\t', '\t', '\t', '\t'],
    left: ['\x1b[D', '\x1bOD', '\x1b[1;5D', '\x1b[1;3D'],
    up: ['\x1b[A', '\x1bOA', '\x1b[1;5A', '\x1b[1;3A'],
    down: ['\x1b[B', '\x1bOB', '\x1b[1;5B', '\x1b[1;3B'],
    right: ['\x1b[C', '\x1bOC', '\x1b[1;5C', '\x1b[1;3C'],
    home: ['\x1b[H', '\x1bOH', '\x1b[1;5H', '\x1b[1;3H'],
    end: ['\x1b[F', '\x1bOF', '\x1b[1;5F', '\x1b[1;3F'],
    pgup: ['\x1b[5~', '\x1b[5~', '\x1b[5;5~', '\x1b[5;3~'],
    pgdn: ['\x1b[6~', '\x1b[6~', '\x1b[6;5~', '\x1b[6;3~'],
    '/': ['/', '/', '/', '\x1b/'],
    '-': ['-', '-', '-', '\x1b-'],
    '_': ['_', '_', '\x1f', '\x1b_'],
    '|': ['|', '|', '|', '\x1b|'],
    '~': ['~', '~', '~', '\x1b~'],
  };
  const show = (x) => JSON.stringify(x);
  for (const k of Object.keys(seqs)) {
    const [plain, app, ctrl, alt] = seqs[k];
    const b0 = term.blurred;
    term.modes.applicationCursorKeysMode = false;
    let n = ws.sent.length; tap(k, true);
    const ok1 = ws.sent.length === n + 1 && last() === plain;
    term.modes.applicationCursorKeysMode = true;
    n = ws.sent.length; tap(k, true);
    const ok2 = ws.sent.length === n + 1 && last() === app;
    term.modes.applicationCursorKeysMode = false;
    tap('ctrl'); n = ws.sent.length; tap(k, true);
    const ok3 = ws.sent.length === n + 1 && last() === ctrl && s.mod === null;
    tap('alt'); n = ws.sent.length; tap(k, true);
    const ok4 = ws.sent.length === n + 1 && last() === alt && s.mod === null;
    assert(ok1 && ok2 && ok3 && ok4 && term.blurred === b0,
      '快捷键 ' + k + '：普通 ' + show(plain) + ' / DECCKM ' + show(app) + ' / Ctrl ' + show(ctrl) + ' / Alt ' + show(alt));
  }

  // Ctrl / Alt：第二下取消；切换后聚焦终端（同 CloudSSH terminal.focus()）
  let f0 = term.focused;
  tap('ctrl');
  assert(s.mod === 'ctrl' && term.focused === f0 + 1 && el('#termKeys').innerHTML.includes('data-tk="ctrl"'), 'Ctrl：点一下锁定，焦点还给终端');
  f0 = term.focused; tap('up');
  assert(term.focused === f0 + 1, '功能键发完也聚焦终端（同 CloudSSH sendInput）');
  tap('ctrl');
  tap('ctrl');
  assert(s.mod === null, 'Ctrl：再点一下取消');
  tap('alt');
  assert(s.mod === 'alt', 'Alt：点一下锁定');
  tap('alt');
  assert(s.mod === null, 'Alt：再点一下取消');
  tap('ctrl'); tap('alt');
  assert(s.mod === 'alt', 'Ctrl 锁着点 Alt：换成 Alt');
  tap('alt');
  // 锁定态在按钮上可见
  const btns = ['ctrl', 'alt'].map(k => { const c = new Set(); const b = {dataset: {tk: k}, classList: {toggle: (x, on) => on ? c.add(x) : c.delete(x)}, attrs: {}, setAttribute(a, v) { this.attrs[a] = v; }, c}; return b; });
  const realQSA = document.querySelectorAll;
  document.querySelectorAll = (q) => q === '#termKeys [data-tk]' ? btns : [];
  tap('ctrl');
  const vis1 = btns[0].c.has('on') && btns[0].attrs['aria-pressed'] === 'true' && !btns[1].c.has('on');
  tap('ctrl');
  const vis2 = !btns[0].c.has('on') && btns[0].attrs['aria-pressed'] === 'false';
  document.querySelectorAll = realQSA;
  assert(vis1 && vis2, 'Ctrl 亮起 / 熄灭同步到按钮（class on + aria-pressed）');
  const css = fs.readFileSync('web/admin.css', 'utf8');
  assert(css.includes('.termkeys button:focus{border-color:var(--line)}') &&
    css.includes('@media (hover:hover){.termkeys button:hover:not(:disabled){border-color:var(--line)}}'), '手机上 hover / focus 粘滞不再像「亮着」');

  // 文档级监听：同 CloudSSH，不拦 pointerdown / mousedown（按钮照常拿焦点），只在 click 里处理
  const fire = (type, k) => {
    const btn = {dataset: {tk: k}};
    const e2 = {type, target: {closest: (q) => q === '[data-tk]' ? btn : null}, prevented: false};
    e2.preventDefault = () => { e2.prevented = true; };
    docListeners.filter(x => x[0] === type).forEach(x => x[1](e2));
    return e2;
  };
  assert(!docListeners.some(x => x[0] === 'pointerdown' || x[0] === 'mousedown'), '不监听 pointerdown / mousedown（不阻止按钮拿焦点）');
  let n0 = ws.sent.length;
  const ck = fire('click', 'up');
  assert(!ck.prevented && ws.sent.length === n0 + 1 && last() === '\x1b[A', 'click 发 ↑');
  fire('click', 'ctrl');
  assert(s.mod === 'ctrl', 'click：Ctrl 锁定');
  fire('click', 'ctrl');
  assert(s.mod === null, 'click：再点 Ctrl 取消');

  // 复制 / 粘贴 / 收起键盘
  const b1 = term.blurred;
  el('#termCopy').hidden = true; term.sel = '';
  tap('copy'); await flush(2);
  assert(el('#termCopy').hidden === false && term.blurred === b1 + 1, '复制：没选区打开纯文本视图（先收键盘，好长按选）');
  ctx.termCloseCopy();
  const realNav = ctx.navigator;
  ctx.navigator = {clipboard: {readText: async () => 'df -h'}};
  tap('ctrl'); tap('paste'); await flush(3);
  assert(term.pasted.filter(x => x === 'df -h').length === 1 && last() === 'df -h' && s.mod === null, '粘贴：只粘一次，不被 Ctrl 改写，锁定清掉');
  ctx.navigator = {};
  tap('paste'); await flush(3);
  const f1 = term.focused;
  ctx.termPasteCancel();
  assert(el('#termPaste').hidden === true && term.focused === f1 + 1, '粘贴框取消：焦点回终端');
  ctx.navigator = realNav;
  el('#termCmds').hidden = true;
  tap('cmds');
  assert(el('#termCmds').hidden === false, '常用命令键打开弹窗');
  ctx.termCmdsClose();

  // 键盘弹起 / 收起都能用
  win.visualViewport = {height: 420, offsetTop: 0, addEventListener: () => {}, removeEventListener: () => {}};
  ctx.termVVMax = 800; ctx.termOnViewport();
  n0 = ws.sent.length; tap('pgup');
  const upOk = tv.classList.contains('kbd') && last() === '\x1b[5~' && ws.sent.length === n0 + 1;
  win.visualViewport.height = 800; ctx.termOnViewport();
  n0 = ws.sent.length; tap('pgdn');
  assert(upOk && !tv.classList.contains('kbd') && last() === '\x1b[6~' && ws.sent.length === n0 + 1, '键盘弹起 / 收起时快捷键都正常发送');
  delete win.visualViewport;

  // ---- 软键盘 + Ctrl / Alt：onData 路径 ----
  tap('ctrl');
  term.dataFn('c');
  assert(last() === '\x03' && s.mod === null, 'Ctrl 锁定 + 软键盘 c（onData）→ ^C');
  term.dataFn('c');
  assert(last() === 'c', '锁定只用一次：紧接着再打 c 就是 c（v1.7.15 起不再按时间丢字）');
  tap('ctrl'); term.dataFn('C');
  assert(last() === '\x03', '输入法自动大写 C 也是 ^C');
  tap('ctrl'); term.dataFn('hello');
  assert(last() === 'hello' && s.mod === null, '输入法一次交出整段词：原样发，锁定用掉（同 CloudSSH）');
  tap('ctrl'); term.dataFn('\x1b[I');
  assert(s.mod === 'ctrl', '焦点上报不吃掉锁定');
  term.dataFn('d');
  assert(last() === '\x04' && s.mod === null, '之后的单字照样 Ctrl（^D）');
  tap('alt'); term.dataFn('b');
  assert(last() === '\x1bb' && s.mod === null, 'Alt 锁定 + 软键盘 b → ESC b');
  tap('alt'); term.dataFn('\x7f');
  assert(last() === '\x1b\x7f', 'Alt + 退格 → ESC DEL（删词）');

  // ---- v1.7.16：输入法处理逐行照搬 CloudSSH ----
  assert(!term.taL.beforeinput && !term.taL.input && term.taL.compositionstart && term.taL.compositionend && term.taL.blur, '隐藏 textarea 只挂 compositionstart / compositionend / blur（同 CloudSSH）');
  assert(!term.taL.keydown && !term.taL.keyup, '非 iOS 不挂 229 keyup 兜底');
  assert(term.taA.autocomplete === 'off' && term.taA.autocorrect === 'off' && term.taA.autocapitalize === 'off' && term.taA.enterkeyhint === 'enter', '隐藏 textarea 关掉自动纠错 / 补全 / 大写（同 CloudSSH）');
  term.textarea.value = 'xc';
  tap('ctrl'); term.dataFn('c');
  assert(last() === '\x03' && term.textarea.value === 'xc', 'Ctrl 用掉后不改 textarea 的值');
  // 回车确认候选：组字中 / keyCode 229 的那一轮回车交给输入法，不发 \r
  const kd = (o) => term.keyFn(Object.assign({key: 'Enter', type: 'keydown', keyCode: 13, isComposing: false}, o));
  term.taL.compositionstart();
  assert(kd({}) === false && kd({type: 'keyup'}) === false, '组字中按回车：交给输入法定稿');
  term.taL.compositionend();
  assert(kd({keyCode: 229}) === false && kd({type: 'keyup'}) === false, 'keydown 229 的回车：这一轮都交给输入法（keyup 时已不在组字也一样）');
  assert(kd({}) === true && kd({type: 'keyup'}) === true, '普通回车照常交给终端');
  term.taL.compositionstart(); term.taL.blur();
  assert(kd({}) === true, '失焦清掉组字状态');
  kd({type: 'keyup'});
  const termSrc = fs.readFileSync('web/term.js', 'utf8');
  assert(!/beforeinput|preventDefault\(\)[^\n]*input|textarea\.value\s*=|\.value = ''/.test(termSrc.slice(termSrc.indexOf('function termInput'), termSrc.indexOf('function termSetMod'))), '输入出口里不取消输入、不写 textarea');
  // iOS：keydown 229 记下 textarea，keyup 后 xterm 没交出数据就补发差异
  {
    const L = {}; const ta = {value: '你好', addEventListener: (t, fn) => { L[t] = fn; }, removeEventListener: (t) => { delete L[t]; }, setAttribute() {}};
    const sent = []; const st = {term: {textarea: ta, focus() {}}, ws: {readyState: 1, send: (b) => sent.push(new TextDecoder().decode(b))}, enc: new TextEncoder(), mod: null, imeBase: null, imeHandled: false, imeTimer: 0};
    ctx.termImeBind(st, true, true);
    assert(L.keydown && L.keyup, 'iOS 挂 229 keydown / keyup 兜底');
    L.keydown({keyCode: 229, isComposing: false}); ta.value = '你好，'; L.keyup({keyCode: 0, isComposing: false});
    await new Promise(r => setTimeout(r, 5));
    assert(sent.join('') === '，', 'iOS：xterm 没交出的标点在 keyup 后补发');
    sent.length = 0;
    L.keydown({keyCode: 229, isComposing: false}); ta.value = '你好， '; ctx.termInput(st, ' '); L.keyup({keyCode: 32, isComposing: false});
    await new Promise(r => setTimeout(r, 5));
    assert(sent.join('') === ' ', 'iOS：xterm 自己交出了就不补发');
    sent.length = 0;
    L.compositionstart(); L.keydown({keyCode: 229, isComposing: true}); ta.value += 'n'; L.keyup({keyCode: 229, isComposing: true});
    await new Promise(r => setTimeout(r, 5));
    assert(sent.length === 0, 'iOS：组字中的拼音不补发');
    ctx.termImeBind(st, false, true);
    assert(!L.keydown && !L.compositionstart, 'iOS 监听解绑');
  }

  // ==== v1.7.9 ====
  // ---- 触摸从有字的行开始：span 被 xterm 重绘换掉后，事件只派发给游离的 span ----
  const mkNode = () => { const L = {}; return {L, addEventListener: (t, fn, o) => { (L[t] = L[t] || []).push({fn, o}); },
    removeEventListener: (t, fn) => { if (L[t]) L[t] = L[t].filter(x => x.fn !== fn); },
    fire(t, e) { (L[t] || []).slice().forEach(x => x.fn(e)); }}; };
  const box9 = mkNode();
  ctx.termTouchBind(s, box9, false);
  ctx.termTouchBind(s, box9, true);
  const opt = (t) => (box9.L[t] || [])[0] && box9.L[t][0].o;
  assert(opt('touchstart').capture && opt('touchmove').capture && opt('touchmove').passive === false && opt('touchend').capture && opt('touchcancel').capture,
    '触摸监听挂在 #termBox 捕获阶段，touchmove 非 passive（v1.7.9）');
  const span = mkNode();
  const evT = (type, touches, changed) => { const x = ev(type, touches, changed); x.target = span; return x; };
  term.buffer.active.viewportY = 500; term.scrolled = []; rafQ.length = 0;
  T = 9000;
  box9.fire('touchstart', evT('touchstart', [tch(7, 100, 100)]));
  assert(s.touch && span.L.touchmove && span.L.touchmove.length === 1 && span.L.touchend.length === 1, '按在字上：touchmove / touchend 也挂到这个 span 本身');
  // 第一下经过 #termBox（span 还在文档里）
  let mv = evT('touchmove', [tch(7, 100, 130)]); T += 16;
  box9.fire('touchmove', mv); span.fire('touchmove', mv);
  assert(term.scrolled.reduce((a, b) => a + b, 0) === -2, '同一个事件经 #termBox 和 span 各到一次：只算一次（30px = 2 行）');
  // 之后 span 被 replaceChildren 换掉：事件只到 span，到不了 #termBox
  for (let i = 2; i <= 10; i++) { T += 16; const m = evT('touchmove', [tch(7, 100, 100 + i * 30)]); span.fire('touchmove', m);
    assert(m.prevented && m.stopped, '游离 span 上的 touchmove 也拦住页面'); }
  assert(term.scrolled.reduce((a, b) => a + b, 0) === -20, '有字的地方一直跟手滚（300px = 20 行），不是只动一下（' + term.scrolled.reduce((a, b) => a + b, 0) + '）');
  T += 200;
  span.fire('touchend', evT('touchend', [], [tch(7, 100, 400)]));
  assert(!s.touch && !(span.L.touchmove || []).length && !(span.L.touchend || []).length, 'touchend 从游离 span 回来：手势结束、解绑 span');
  // 从空白处（目标就是容器本身）不额外挂
  const bx = ev('touchstart', [tch(8, 10, 10)]); bx.target = box9; s.touchBox = box9;
  box9.fire('touchstart', bx);
  assert(!s.touchEl, '空白处按下：不在容器上重复挂');
  box9.fire('touchend', ev('touchend', [], [tch(8, 10, 10)]));
  ctx.termTouchBind(s, box9, false);
  assert(!(box9.L.touchstart || []).length && !(box9.L.touchmove || []).length, '解绑 #termBox 上的触摸监听');

  // ---- touchend 丢了也不会永远卡住视口调整；收键盘后恢复全屏 ----
  win.visualViewport = {height: 800, offsetTop: 0, addEventListener: () => {}, removeEventListener: () => {}};
  ctx.termVVMax = 0; ctx.termOnViewport();
  win.visualViewport.height = 450; win.visualViewport.offsetTop = 0; ctx.termOnViewport();
  assert(tv.style.height === '450px' && tv.classList.contains('kbd'), '键盘弹出：缩到可视区');
  T = 20000;
  ctx.termTouchStart(s, ev('touchstart', [tch(9, 10, 300)])); // 之后再没有 touchend
  win.visualViewport.height = 800; ctx.termOnWinResize();
  assert(tv.style.height === '450px' && s.vvDirty, '手指刚按下时收键盘：先推迟');
  T += 4000;
  ctx.termOnWinResize();
  assert(tv.style.height === '' && tv.style.top === '' && !tv.classList.contains('kbd') && !s.touch, '手势 3 秒没动静当已结束：键盘收起后终端铺满全屏，不露出面板页面');
  win.visualViewport.height = 450; ctx.termOnViewport();
  win.visualViewport.height = 800;
  term.taL.blur();
  assert(tv.style.height === '' && !tv.classList.contains('kbd'), '终端输入框失焦（收键盘）：再量一次视口，恢复全屏');
  delete win.visualViewport;
  document.documentElement = new El('html');
  ctx.termLockPage(true);
  assert(document.body.classList.contains('termopen') && document.documentElement.classList.contains('termopen'), '终端打开时 html / body 都锁住，后面的页面不滚');
  ctx.termLockPage(false);
  assert(!document.body.classList.contains('termopen') && !document.documentElement.classList.contains('termopen'), '关掉解锁');
  ctx.termLockPage(true);
  delete document.documentElement;

  ctx.termClose();
  assert(!term.taL.blur, '关终端时解绑 textarea 监听');
}

// ---- v1.7.0 跨 VPS 用户 ----
{
  ctx.srvCur = 'local';
  ctx.srvList = [{id: 'local', name: '本机', online: true}];
  assert(!ctx.xMulti(), '只有本机时不走多 VPS');
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}];
  assert(ctx.xMulti(), '有子机且在本机时走多 VPS');
  ctx.srvCur = 'ab12';
  assert(!ctx.xMulti(), '切到子机时不走多 VPS');
  ctx.srvCur = 'local';
  // 表单：按 VPS 分组，已选的打勾，离线 VPS 上已选的保留
  const servers = [
    {id: 'local', name: '本机', online: true, nodes: [{file: 'vless-ws-1.json', tag: 'vless-ws-1', port: 443}]},
    {id: 'ab12', name: '东<b>京', online: true, nodes: [{file: 'trojan-1.json', tag: 'trojan-1', port: 8443}]},
    {id: 'cd34', name: '大阪', online: false, nodes: []},
  ];
  const h = ctx.xNodesHTML(servers, {'ab12|trojan-1.json': true, 'cd34|hysteria2-1.json': true});
  assert(h.includes('<strong>本机</strong>') && h.includes('东&lt;b&gt;京') && h.includes('大阪'), '按 VPS 分组且转义');
  assert(h.includes('value="ab12|trojan-1.json" checked'), '已选入站打勾');
  assert(!h.includes('value="local|vless-ws-1.json" checked'), '没选的不打勾');
  assert(h.includes('value="cd34|hysteria2-1.json" checked') && h.includes('离线'), '离线 VPS 上已选的入站保留');
  // 取勾选
  const realQSA = ctx.document.querySelectorAll;
  ctx.document.querySelectorAll = (sel) => sel === '#saFiles input:checked'
    ? [{value: 'local|vless-ws-1.json'}, {value: 'ab12|trojan-1.json'}] : [];
  const picked = ctx.xPickedNodes();
  assert(JSON.stringify(picked) === '[{"server":"local","file":"vless-ws-1.json"},{"server":"ab12","file":"trojan-1.json"}]', '取到 VPS + 入站');
  // 提交：发到 /api/xusers/save（主面板），带分组节点
  const realFetch = ctx.fetch;
  let sent = [];
  ctx.fetch = async (url, opts) => {
    sent.push({url, opts});
    if(url === 'api/xusers/save') return {ok: true, status: 200, json: async () => ({user: {name: 'alice'}, results: [{name: '本机', ok: true}, {name: '东京', ok: false, error: '离线'}]})};
    return {ok: true, status: 200, json: async () => ({subs: [], users: []})};
  };
  vm.runInContext(`xForm = {on: true, edit: ''}`, ctx);
  el('#saName').value = 'alice'; el('#saUUID').value = '';
  el('#saGo').disabled = false; el('#saSite').hidden = true;
  clearToast();
  await ctx.submitSubAdd({type: 'click'});
  await flush(10);
  const save = sent.find(x => x.url === 'api/xusers/save');
  assert(save && !(save.opts.headers || {})['X-Fanout-Server'], '跨 VPS 用户发给主面板');
  const sb = JSON.parse(save.opts.body);
  assert(sb.name === 'alice' && sb.nodes.length === 2 && sb.nodes[1].server === 'ab12' && sb.edit === false, '请求带用户名和分组入站');
  assert(el('#toast').textContent.includes('待同步：东京'), '部分 VPS 失败提示待同步');
  // 只勾本机：走原来的单机接口
  sent = [];
  ctx.document.querySelectorAll = (sel) => sel === '#saFiles input:checked' ? [{value: 'local|vless-ws-1.json'}] : [];
  ctx.fetch = async (url, opts) => { sent.push({url, opts}); return {ok: true, status: 200, json: async () => (url === 'api/subs/add' ? {sub: {name: 'bob', links: []}} : {subs: [], users: []})}; };
  vm.runInContext(`xForm = {on: true, edit: ''}`, ctx);
  el('#saGo').disabled = false;
  await ctx.submitSubAdd({type: 'click'});
  await flush(10);
  const single = sent.find(x => x.url === 'api/subs/add');
  assert(single && JSON.stringify(JSON.parse(single.opts.body).files) === '["vless-ws-1.json"]', '只勾本机的新用户仍走单机接口');
  assert(!sent.some(x => x.url === 'api/xusers/save'), '只勾本机不建跨 VPS 用户');
  ctx.document.querySelectorAll = realQSA;
  ctx.fetch = realFetch;
  // 卡片
  const card = ctx.xUserCardHTML({name: 'a<b>', sub_url: 'https://sub.example.com/x', used: 1073741824, limit_bytes: 2147483648, disabled: true,
    links: ['vless://1', 'vless://2'], servers: [
      {id: 'local', name: '本机', online: true, files: ['vless-ws-1.json']},
      {id: 'ab12', name: '东京', online: false, stale: true, files: ['trojan-1.json']},
      {id: 'cd34', name: '大阪', online: true, pending: true, error: '离线', files: ['h-1.json']}]});
  assert(card.includes('a&lt;b&gt;') && card.includes('多 VPS') && card.includes('已停用'), '卡片：转义、多 VPS 标签、停用');
  assert(card.includes('已用 1.00 GB / 2.00 GB') || card.includes('/ 2'), '卡片：合计用量与限额');
  assert(card.includes('东京 · 1 缓存') && card.includes('大阪 · 1 待同步'), '卡片：各台状态（缓存 / 待同步）');
  assert(card.includes('data-xact="edit"') && card.includes('data-xact="delete"') && card.includes('data-xact="reset"'), '卡片：编辑 / 删除 / 重置');
  assert(!ctx.xUserCardHTML({name: 'n', used: 0, servers: [], links: []}).includes('data-xact="reset"'), '没用量不显示重置');
  assert(ctx.xUserCardHTML({name: 'n', used: 0, servers: [], links: [], auto_join: true}).includes('新节点自动加入：开'), '跨 VPS 用户卡片显示自动加入开关');
  assert(ctx.xUserCardHTML({name: 'n', used: 0, servers: [], links: [], period: 'month'}).includes('每月清零'), '跨 VPS 用户卡片显示清零周期');
  // 用户列表里跨 VPS 用户与单机用户一起列
  vm.runInContext(`xState = {users: [{name: 'xu', used: 0, servers: [], links: []}]}`, ctx);
  vm.runInContext(`subsState = {subs: [{name: 'solo', protocols: ['vless-ws-1'], links: []}]}`, ctx);
  ctx.renderSubs();
  assert(el('#subs').innerHTML.includes('data-xuser="xu"') && el('#subs').innerHTML.includes('data-sub="solo"'), '列表同时有跨 VPS 与单机用户');
  assert(el('#scount').textContent === '2 个', '用户数含跨 VPS 用户');
  ctx.srvCur = 'ab12';
  ctx.renderSubs();
  assert(!el('#subs').innerHTML.includes('data-xuser'), '切到子机时不列跨 VPS 用户');
  ctx.srvCur = 'local';
  assert(ctx.xResultsText([{name: 'A', ok: true}, {name: 'B', ok: false}]) === '待同步：B', '失败的 VPS 列为待同步');
}


// ---- v1.7.1 VPS 页：添加弹窗、修改、卡片状态 ----
{
  assert(webGo.includes('<h2>VPS · 本面板</h2>'), 'VPS 弹窗标明管的是本面板的清单');
  const boxHTML = webGo.slice(webGo.indexOf('<div class="modal" id="srvbox">'), webGo.indexOf('<div class="modal" id="srvadd">'));
  assert(boxHTML.includes('id="srvAddOpen"') && boxHTML.includes('添加 VPS') && !boxHTML.includes('id="srvConn"'), 'VPS 页是「添加 VPS」按钮，表单在弹窗里');
  assert(webGo.includes('id="srvadd"') && webGo.includes('id="srvConn"') && webGo.includes('id="srvName"'), '添加弹窗有名称和连接串');
  assert(webGo.includes('install.sh) --agent') && webGo.includes('data-copy-id="srvCmdInstall"'), '添加弹窗给子机安装命令并可复制');
  assert(webGo.includes('id="srvedit"') && webGo.includes('id="seHost"') && webGo.includes('id="sePort"') && webGo.includes('id="seRepair"'), '修改弹窗：名称、地址、端口、更新连接串');
  // 卡片：服务状态、资源
  const info = {hostname: 'tyo', version: 'v1.7.1', cpu: 12.5, cores: 2, mem_used: 512 * 1048576, mem_total: 2048 * 1048576,
    disk_used: 5 * 1073741824, disk_total: 20 * 1073741824, net_rx_rate: 2048, net_tx_rate: 1024, net_rx: 3 * 1073741824, net_tx: 1073741824,
    uptime: 3600, terminal: true, services: [{name: 'sing-box', running: true}, {name: 'nginx', running: false}, {name: 'fanout', running: true}, {name: 'ufw', running: true}], singbox_version: '1.14.8'};
  const card = ctx.srvRowHTML({id: 'ab12', name: '东京', host: '1.2.3.4', port: 24999, online: true, info});
  for (const k of ['sing-box 运行', 'nginx 停止', 'fanout 运行', '防火墙 运行']) assert(card.includes(k), '卡片服务状态：' + k);
  assert(!card.includes('ufw'), '防火墙统一叫「防火墙」');
  assert(card.includes('12.5% · 2核') && card.includes('512M/2.0G') && card.includes('5.0G/20G') && card.includes('<span>磁盘</span>'), '卡片 CPU / 内存 / 磁盘');
  assert(card.includes('↑1.0K/s ↓2.0K/s') && card.includes('↑1.0G ↓3.0G') && card.includes('1时0分'), '卡片网速、流量、运行时间');
  assert(!card.includes('1.2.3.4') && !card.includes('24999'), 'v1.7.3：卡片不显示地址和端口');
  assert(!card.includes('tyo') && !card.includes('v1.7.1') && !card.includes('1.14.8') && !card.includes('srvinfo'), 'v1.7.3：卡片不显示主机名 / 版本行');
  // v1.7.3 固定四行：名称+状态 / 服务 / CPU 内存 磁盘 / 网络 流量 运行，然后按钮
  const pos = ['class="srvtop"', '东京', '在线', 'class="srvchips"', 'sing-box 运行', 'nginx 停止', 'fanout 运行', '防火墙 运行',
    '<span>CPU</span>', '<span>内存</span>', '<span>磁盘</span>', '<span>网络</span>', '<span>流量</span>', '<span>运行</span>', 'class="acts"'].map(k => card.indexOf(k));
  assert(pos.every((v, i) => v >= 0 && (i === 0 || v > pos[i - 1])), '卡片布局顺序');
  assert((card.match(/class="srvstats"/g) || []).length === 2, '资源两行：CPU 内存 磁盘 / 网络 流量 运行');
  const bare = ctx.srvRowHTML({id: 'cd34', name: '大阪', host: '5.6.7.8', online: false, error: '离线'});
  assert((bare.match(/class="srvstats"/g) || []).length === 2 && bare.includes('class="srvchips"') && bare.includes('防火墙 -') && !bare.includes('5.6.7.8'), '离线卡片同样四行，尺寸一致');
  // v1.7.4：防火墙服务在跑但没设拦截规则 → 红色「未拦截」，不报「运行」；真的在拦才是绿色运行
  const chips = (name, running, blocking) => ({...info, services: [{name: 'sing-box', running: true}, {name: 'nginx', running: true},
    {name: 'fanout', running: true}, (blocking === undefined ? {name, running} : {name, running, blocking})]});
  const noFw = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: chips('nftables', true, false)});
  assert(noFw.includes('<span class="badge bad">防火墙 未拦截</span>'), 'VPS 卡片：没开拦截显示红色「未拦截」');
  assert(!noFw.includes('防火墙 运行'), 'VPS 卡片：没开拦截不能报运行');
  const fwOn = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: chips('nftables', true, true)});
  assert(fwOn.includes('<span class="badge ok">防火墙 运行</span>'), 'VPS 卡片：开着拦截显示运行');
  const fwOld = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: chips('ufw', true)});
  assert(fwOld.includes('<span class="badge ok">防火墙 运行</span>'), 'VPS 卡片：老版本子机没有 blocking 字段仍按运行显示');
  const adminCss = fs.readFileSync(new URL('./admin.css', import.meta.url), 'utf8');
  assert(/\.srvrow\{[^}]*display:flex[^}]*flex-direction:column[^}]*min-height:180px/.test(adminCss), 'VPS 卡片弹性高度（24h平均行不裁按钮）');
  assert(card.includes('24h平均') && card.includes('等待 agent 更新'), 'VPS 卡片 24h平均行（老 agent 显示等待更新）');
  const overCard = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: {...info, avg24: {cpu: 85, cpu_known: true, mem: 60, updated: '2026-12-31'}, cpu_guard: {over: true, top: [{name: 'sing-box', cpu: 60}]}}});
  assert(overCard.includes('超提醒线') && overCard.includes('占用最高') && overCard.includes('sing-box 60%'), 'VPS 卡片超提醒线标红带 top 进程');
  // v1.10.19：卡片行严格「CPU x% 详情 · 内存 x% 详情」，总量/日期/不足24h 不上卡片
  const avgCard = ctx.srvRowHTML({id: 'ab12', name: '东京', online: true, info: {...info,
    avg24: {cpu: 3.3, cpu_known: true, mem: 34.4, mem_used_avg: 683 * 1048576, mem_total: 2048 * 1048576, partial: true, hours: 5, updated: '2026-12-31'}}});
  assert(avgCard.includes('CPU 3.3% <button class="srvdetail" data-usagedetail="cpu" data-srv="ab12">详情</button> · 内存 34.4% <button class="srvdetail" data-usagedetail="mem" data-srv="ab12">详情</button>'), '24h平均卡片行格式');
  assert(!avgCard.includes('不足24h') && !avgCard.includes('683M') && !avgCard.includes('12-31 更新'), '卡片不显示不足24h/总量/日期');
  // 详情弹窗：按需拉取、程序名转义、不足24h 只在弹窗注明
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}];
  const fetchBeforeDetail = ctx.fetch;
  let detailReq = null;
  ctx.fetch = async (url, opts) => { detailReq = {url, opts}; return {ok: true, status: 200, json: async () => ({
    partial: true, hours: 5, updated: '2026-12-31',
    cpu_avg: 3.3, mem_avg: 34.4, mem_used_avg: 683 * 1048576, mem_total: 2048 * 1048576,
    cpu: [{name: '<img src=x>', cpu: 2.5}, {name: '其他', cpu: 0.8}],
    mem: [{name: 'sing-box', rss: 683 * 1048576, mem_pct: 34.4}]})}; };
  await ctx.openUsageDetail('ab12', 'cpu');
  assert(detailReq.url === 'api/servers/usage-detail' && JSON.parse(detailReq.opts.body).id === 'ab12', '详情按需走主面板端点');
  assert(el('#srvUsageTitle').textContent === '东京 · CPU 24h平均详情', '详情弹窗标题带机器名与类型');
  const usageBody = el('#srvUsageBody').innerHTML;
  assert(usageBody.includes('不足24h，按已有 5 小时平均') && usageBody.includes('&lt;img') && !usageBody.includes('<img'), '弹窗注明时段且程序名转义');
  assert(usageBody.includes('2.5%') && usageBody.includes('其他') && usageBody.includes('steal'), 'CPU 详情榜与口径说明');
  await ctx.openUsageDetail('ab12', 'mem');
  assert(el('#srvUsageBody').innerHTML.includes('<b class="usageval"><i>683M</i><em>·</em><i>34.4%</i></b>') && el('#srvUsageBody').innerHTML.includes('整机内存平均 34.4%（683M/2.0G）'), '内存详情榜数值/点/占比分列对齐+整机总量');
  assert(el('#srvUsageBody').innerHTML.includes('各程序内存按 PSS 平均（共享页分摊不重复计）；合计小于整机已用属正常（缓存与内核占用不算在程序头上）') && !el('#srvUsageBody').innerHTML.includes('共享页多进程重复计'), '内存详情 PSS 口径说明');
  assert(usageBody.includes('<b class="usageval"><i>2.5%</i></b>'), 'CPU 详情占比同列对齐');
  assert(/\.usageval i\{[^}]*min-width:52px[^}]*text-align:right/.test(adminCss) && /\.usageval em\{[^}]*width:16px[^}]*text-align:center/.test(adminCss), '详情行点固定列宽对齐 CSS');
  ctx.fetch = async () => ({ok: true, status: 200, json: async () => ({error: '子机版本过旧，等待 agent 更新'})});
  await ctx.openUsageDetail('ab12', 'cpu');
  assert(el('#srvUsageBody').innerHTML.includes('等待 agent 更新') && el('#srvUsageRetry').hidden === false, '详情失败弹窗报错可重试');
  ctx.fetch = fetchBeforeDetail;
  assert(adminCss.includes('.srvsel{flex:0 1 300px;min-width:0}') && adminCss.includes('max-width:300px'), 'VPS 切换器加宽到 300px，可收缩');
  for (const b of ['data-term="ab12"', 'data-srvedit="ab12"', 'data-srvtest="ab12"', 'data-srvdel="ab12"']) assert(card.includes(b), '卡片按钮：' + b);
  const localCard = ctx.srvRowHTML({id: 'local', name: '本机', online: true, info});
  assert(localCard.includes('data-term="local"') && localCard.includes('data-termlocal') && localCard.includes('data-srvedit="local"') && localCard.includes('sing-box 运行'), '本机卡片：终端 + 修改 + 开关 + 状态');
  const down = ctx.srvRowHTML({id: 'ab12', name: '东京', online: false, panel_down: true, error: '面板未运行', info});
  assert(down.includes('class="warn">面板未运行') && down.includes('dot warn') && !down.includes('data-term="ab12"'), '面板未运行：黄色状态、不给终端');
  // 添加：双击只发一次
  const realFetch = ctx.fetch;
  let posts = [];
  let release;
  ctx.fetch = (url, opts) => {
    posts.push({url, opts});
    const resp = {ok: true, status: 200, json: async () => ({ok: true, name: '东京'})};
    if (posts.length > 1) return Promise.resolve(resp);
    return new Promise(r => { release = () => r(resp); });
  };
  ctx.openSrvAdd('');
  assert(el('#srvAddTitle').textContent === '添加 VPS' && el('#srvAddCmdWrap').hidden === false, '添加模式');
  assert(el('#srvRevPane').hidden === false && el('#srvDirectPane').hidden === true && el('#srvAdd').hidden === true, '添加默认是反向：一行命令');
  assert(posts.length === 1 && posts[0].url === 'api/servers/join/urls', '反向页自动读主面板地址');
  ctx.srvAddMode('direct');
  assert(el('#srvDirectPane').hidden === false && el('#srvAdd').hidden === false, '切到直连贴连接串');
  posts = [];
  el('#srvConn').value = 'fanout://x'; el('#srvName').value = '东京';
  const p1 = ctx.srvAdd(); const p2 = ctx.srvAdd();
  assert(posts.length === 1 && el('#srvAdd').disabled === true, '提交中按钮禁用，双击只发一次');
  release(); await p1; await p2; await flush(10);
  assert(posts[0].url === 'api/servers/add' && posts.filter(x => x.url === 'api/servers/add').length === 1, '添加走 /api/servers/add，只发一次');
  // 更新连接串：走 repair，带 id
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', host: '1.2.3.4', port: 24999, online: false}];
  posts = [];
  ctx.fetch = async (url, opts) => { posts.push({url, opts}); return {ok: true, status: 200, json: async () => ({ok: true, updated: true, name: '东京'})}; };
  ctx.openSrvAdd('ab12');
  assert(el('#srvAddTitle').textContent === '更新连接串 · 东京' && el('#srvAddCmdWrap').hidden === true, '更新连接串模式');
  el('#srvConn').value = 'fanout://y';
  await ctx.srvAdd(); await flush(10);
  assert(posts[0].url === 'api/servers/repair' && JSON.parse(posts[0].opts.body).id === 'ab12', '更新连接串带 id');
  // 修改：预填并提交
  ctx.openSrvEdit('ab12');
  assert(el('#seName').value === '东京' && el('#seHost').value === '1.2.3.4' && el('#sePort').value === '24999', '修改弹窗预填');
  el('#sePort').value = '25000';
  posts = [];
  await ctx.srvEditSave(); await flush(10);
  const eb = JSON.parse(posts[0].opts.body);
  assert(posts[0].url === 'api/servers/edit' && eb.id === 'ab12' && eb.port === 25000 && eb.host === '1.2.3.4', '修改提交 id / 地址 / 端口');
  // 多台建入站：别的 VPS 没有所选证书 → 不发创建、报缺哪张证书
  ctx.srvCur = 'local';
  const sent = [];
  ctx.fetch = async (url, opts) => {
    const sid = (opts && opts.headers && opts.headers['X-Fanout-Server']) || 'local';
    sent.push(sid + ' ' + url);
    if (url === 'api/nodes') return {ok: true, status: 200, json: async () => ({cert_domains: sid === 'cd34' ? ['a.example.com'] : []})};
    return {ok: true, status: 200, json: async () => ({node: {tag: 'vless-ws-tls-1'}})};
  };
  ctx.srvList = [{id: 'local', name: '本机', online: true}, {id: 'ab12', name: '东京', online: true}, {id: 'cd34', name: '大阪', online: true}];
  const res = await ctx.createOnServers({protocol: 'vless', domain: 'a.example.com'}, ['local', 'ab12', 'cd34']);
  assert(res[0].ok && !res[1].ok && res[1].error === '缺少 a.example.com 的证书' && res[2].ok, '缺证书的子机直接报错，有证书的照建');
  assert(!sent.includes('ab12 api/nodes/create') && sent.includes('cd34 api/nodes/create') && !sent.includes('local api/nodes'), '缺证书的不发创建；当前 VPS 不预检');
  ctx.fetch = realFetch;
  // 跨 VPS 用户：有 JSON 订阅就显示并可复制
  const xc = ctx.xUserCardHTML({name: 'a', sub_url: 'https://s/x', sub_json_url: 'https://s/x-json', used: 0, servers: [], links: []});
  assert(xc.includes('https://s/x-json') && xc.includes('data-xact="copyjson"'), '跨 VPS 用户显示 JSON 订阅');
}

// ---- v1.7.7 通行密钥 ----
{
  const authGo = fs.readFileSync('auth.go', 'utf8');
  const webGo7 = fs.readFileSync('web.go', 'utf8');
  const pkSrc = fs.readFileSync('web/passkey.js', 'utf8');
  assert(authGo.includes('通行密钥登录') && authGo.includes('{{PKJS}}') && !/\son(click|submit)=/i.test(authGo), '登录页有通行密钥按钮，脚本内联带 nonce，无内联事件属性');
  assert(webGo7.includes('{{JS6}}') && webGo7.includes('id="pkList"') && webGo7.includes('id="pkAdd"') && !webGo7.includes('id="taPk"'), '主页面嵌入通行密钥脚本、设置区；终端不再有通行密钥按钮');
  assert(!/\son(click|submit|change)=/i.test(webGo7.slice(webGo7.indexOf('通行密钥'), webGo7.indexOf('登录会话'))), '设置的通行密钥区无内联事件属性');
  assert(!pkSrc.includes('</script') && !pkSrc.includes('{{'), 'passkey.js 能安全内联');
  // IP 判断
  assert(ctx.pkIsIPHost('1.2.3.4') && ctx.pkIsIPHost('[2001:db8::1]') && ctx.pkIsIPHost('::1') && !ctx.pkIsIPHost('panel.example.com') && !ctx.pkIsIPHost('a1.b2'), 'IP 主机识别');
  // base64url 来回
  const buf = ctx.pkB64ToBuf('AQID_-8');
  const bytes = Array.from(new Uint8Array(buf));
  assert(bytes.join(',') === '1,2,3,255,239' && ctx.pkBufToB64(buf) === 'AQID_-8', 'base64url 互转（无填充、- _）');
  // 状态
  ctx.window.PublicKeyCredential = function(){};
  ctx.navigator.credentials = {};
  ctx.location.protocol = 'https:'; ctx.location.hostname = '203.0.113.5';
  assert(ctx.pkState() === '需用域名访问', 'IP 访问：需用域名访问');
  ctx.location.hostname = 'panel.example.com';
  ctx.navigator.credentials = {get: () => null, create: () => null};
  assert(ctx.pkState() === '', '域名 + https：可用');
  // 参数转换
  const co = ctx.pkCreateOpts({publicKey: {challenge: 'AQID', user: {id: 'BAUG', name: 'fanout'}, excludeCredentials: [{type: 'public-key', id: 'BwgJ'}], rp: {id: 'panel.example.com'}}});
  assert(co.publicKey.challenge instanceof ArrayBuffer || Object.prototype.toString.call(co.publicKey.challenge) === '[object ArrayBuffer]', '创建参数：challenge 转 ArrayBuffer');
  assert(new Uint8Array(co.publicKey.user.id)[0] === 4 && new Uint8Array(co.publicKey.excludeCredentials[0].id)[2] === 9 && co.publicKey.rp.id === 'panel.example.com', '创建参数：user.id / excludeCredentials 转换，其余原样');
  const go = ctx.pkGetOpts({publicKey: {challenge: 'AQID', allowCredentials: [{type: 'public-key', id: 'BwgJ'}], userVerification: 'required'}});
  assert(new Uint8Array(go.publicKey.allowCredentials[0].id)[0] === 7 && go.publicKey.userVerification === 'required', '验证参数转换');
  const u8 = a => new Uint8Array(a).buffer;
  const att = ctx.pkCredJSON({id: 'Cg', rawId: u8([10]), type: 'public-key', authenticatorAttachment: 'platform', getClientExtensionResults: () => ({}),
    response: {clientDataJSON: u8([1]), attestationObject: u8([2]), getTransports: () => ['internal']}});
  assert(att.rawId === 'Cg' && att.response.attestationObject === 'Ag' && att.response.transports[0] === 'internal' && att.authenticatorAttachment === 'platform', '注册结果转 JSON');
  const asr = ctx.pkCredJSON({id: 'Cg', rawId: u8([10]), type: 'public-key',
    response: {clientDataJSON: u8([1]), authenticatorData: u8([3]), signature: u8([4]), userHandle: u8([5])}});
  assert(asr.response.authenticatorData === 'Aw' && asr.response.signature === 'BA' && asr.response.userHandle === 'BQ' && !asr.response.attestationObject, '断言结果转 JSON');
  assert(ctx.pkErrMsg({name: 'NotAllowedError'}) === '已取消' && ctx.pkErrMsg({name: 'InvalidStateError'}) === '已添加过', '错误提示简短');

  // 设置：列表 / IP 置灰
  ctx.renderPasskeys({ok: true, host: 'panel.example.com', keys: [
    {id: 'aWQx', name: '手机<b>', rp_id: 'panel.example.com', created: 1765500000, last_used: 0},
    {id: 'aWQy', name: '电脑', rp_id: 'old.example.com', created: 1765500000, last_used: 1765510000}]});
  const lh = el('#pkList').innerHTML;
  assert(lh.includes('手机&lt;b&gt;') && lh.includes('data-pkdel="aWQx"') && lh.includes('未使用') && lh.includes('最后使用') && lh.includes('old.example.com'), '列表：名称转义、删除按钮、最后使用、别的域名标出');
  assert(el('#pkAdd').disabled === false && el('#pkState').textContent === '2 个', '域名访问可添加');
  ctx.location.hostname = '203.0.113.5';
  ctx.renderPasskeys({ok: false, error: '需用域名访问', host: '', keys: []});
  assert(el('#pkAdd').disabled === true && el('#pkState').textContent === '需用域名访问', 'IP 访问：添加置灰，显示需用域名访问');
  ctx.location.hostname = 'panel.example.com';
  // 添加：先再确认（口令或验证码），再调设备
  ctx.renderPasskeys({ok: true, host: 'panel.example.com', keys: []});
  ctx.pkTOTP = true;
  el('#pkAdd').onclick();
  assert(el('#pkConfirmRow').hidden === false, '点添加出现再确认');
  const realFetch = ctx.fetch;
  let calls = [];
  ctx.fetch = async (url, opts) => {
    calls.push({url, body: opts && opts.body ? JSON.parse(opts.body) : null});
    if (url === 'api/settings/passkeys/begin') return {ok: true, status: 200, json: async () => ({publicKey: {challenge: 'AQID', user: {id: 'BAUG'}, rp: {id: 'panel.example.com'}}})};
    if (url === 'api/settings/passkeys/finish') return {ok: true, status: 200, json: async () => ({ok: true, name: 'n'})};
    return {ok: true, status: 200, json: async () => ({ok: true, host: 'panel.example.com', keys: []})};
  };
  let created = null;
  ctx.navigator.credentials = {get: () => null, create: async o => { created = o; return {id: 'Cg', rawId: u8([10]), type: 'public-key',
    response: {clientDataJSON: u8([1]), attestationObject: u8([2])}}; }};
  el('#pkPw').value = ''; el('#pkCode').value = '';
  clearToast();
  await ctx.pkAddGo();
  assert(!calls.length && el('#toast').textContent === '填口令或验证码', '没再确认不发请求');
  el('#pkName').value = '手机'; el('#pkPw').value = 'secretpw1';
  await ctx.pkAddGo(); await flush(10);
  assert(calls[0].url === 'api/settings/passkeys/begin' && calls[0].body.name === '手机' && calls[0].body.password === 'secretpw1', '添加开始带名称和口令');
  assert(created && created.publicKey.user.id instanceof Object && calls[1].url === 'api/settings/passkeys/finish' && calls[1].body.response.attestationObject === 'Ag', '设备创建后提交结果');
  assert(el('#pkPw').value === '' && el('#pkGo').disabled === false, '提交后清空口令、按钮恢复');

  assert(typeof ctx.termPasskeyGo === 'undefined' && typeof ctx.pkTermAssert === 'undefined', '终端不再用通行密钥再验证（v1.7.17）');
  ctx.fetch = realFetch;
}


// ---- v1.7.17：文件管理 / 防火墙管理 ----
{
  const webGo17 = fs.readFileSync('web.go', 'utf8');
  assert(webGo17.includes('id="tvFiles"') && webGo17.includes('id="fmbox"') && webGo17.includes('id="fmedit"'), '终端标题栏有「文件」按钮与文件管理弹窗');
  assert(webGo17.includes('{{JS7}}') && webGo17.includes('{{JS8}}'), '文件管理 / 防火墙管理脚本内联进页面');
  const realFetch = ctx.fetch;
  const calls = [];
  ctx.fetch = async (url, opts) => {
    calls.push({url, opts});
    if (String(url).startsWith('api/term/files/list')) return {ok: true, status: 200, json: async () => ({path: '/root', parent: '/', entries: [
      {name: 'etc', dir: true, size: 4096, mode: 'rwxr-xr-x', mtime: 1700000000},
      {name: 'a <b>.txt', dir: false, size: 2048, mode: 'rw-r--r--', mtime: 1700000000}]})};
    return {ok: true, status: 200, json: async () => ({})};
  };
  ctx.termSess = {server: 'ab12', name: '东京'};
  ctx.fmOpen();
  await flush(10);
  assert(el('#fmTitle').textContent === '文件 · 东京', '文件管理标题带 VPS 名');
  const lu = calls.find(c => String(c.url).startsWith('api/term/files/list'));
  assert(lu && lu.url.includes('server=ab12') && lu.url.includes('path=%2Froot') && !((lu.opts || {}).headers || {})['X-Fanout-Server'], '列目录发给主面板、带 server 与 /root');
  const fh = el('#fmList').innerHTML;
  assert(fh.includes('a &lt;b&gt;.txt') && !fh.includes('a <b>.txt'), '文件名转义');
  assert(fh.indexOf('etc') < fh.indexOf('a &lt;b&gt;'), '目录在前');
  assert(fh.split('data-fmdl=').length - 1 === 1 && fh.split('data-fmrm=').length - 1 === 2, '目录没有下载，都能删');
  assert(el('#fmPath').value === '/root', '路径框显示当前目录');
  assert(ctx.fmURL('download', {path: '/root/x y'}) === 'api/term/files/download?server=ab12&path=%2Froot%2Fx+y', '下载地址');
  // 防火墙管理
  ctx.srvCur = 'local';
  ctx.fetch = async (url) => ({ok: true, status: 200, json: async () => (url === 'api/fwmgr'
    ? {nft: true, status: '运行中', mode: '开启', pm: true, pm_count: 1, ssh: '22', nat: ['8443 -> 10.0.0.2:443'], f2b: true, f2b_run: false,
       limits: [{port: 443, quota: '1024', rate: '5mbit', used: 1048576, monthly: true, blocked: false}]} : {})});
  await ctx.openFwMgr();
  await flush(10);
  const wh = el('#fwmgrBody').innerHTML;
  for (const k of ['开启拦截', '关闭拦截', '安装更新', '停止运行', '程序重启', '清理未运行端口', '修改端口', '密钥登录', '封禁 IP', '启动 / 配置'])
    assert(wh.includes('>' + k + '<'), '防火墙管理有「' + k + '」');
  assert(wh.includes(':443') && wh.includes('1024MB') && wh.includes('5Mbps') && wh.includes('每月') && wh.includes('8443 -&gt; 10.0.0.2:443'), '限速与转发显示');
  ctx.fetch = realFetch;
}

// ---- v1.7.18：密钥登录 / 文件管理分批 + 空格 + 下载出错 / 终端标题栏 / 从 VPS 弹窗直接开终端 ----
{
  const realFetch = ctx.fetch, realConfirm = ctx.confirmBox;
  ctx.confirmBox = async () => true;
  const webGo18 = fs.readFileSync('web.go', 'utf8');
  assert(webGo18.includes('id="fwkeys"') && webGo18.includes('id="fwkeysBody"'), '密钥登录弹窗');
  // 防火墙管理：SSH 段是「密钥登录」入口，不再有一键覆盖的 ssh_key
  ctx.srvCur = 'local';
  ctx.fetch = async (url) => ({ok: true, status: 200, json: async () => (url === 'api/fwmgr' ? {nft: true, status: '运行中', mode: '开启', ssh: '22', busy: true} : {})});
  await ctx.openFwMgr();
  await flush(10);
  const wh = el('#fwmgrBody').innerHTML;
  assert(wh.includes('data-fwkeys="1"') && !wh.includes('ssh_key'), '密钥登录进管理页，不再一键覆盖');
  assert(wh.includes('执行中'), '动作执行中状态照样显示');
  // 密钥列表
  const posts = [];
  let reply = {keys: [
    {fp: 'SHA256:aaaaaaaaaaaaaaaaaaaaaaaa', type: 'ssh-ed25519', comment: 'fanout-1', installed: true, saved: true},
    {fp: 'SHA256:bbbbbbbbbbbbbbbbbbbbbbbb', type: 'ssh-rsa', comment: 'me@laptop <x>', installed: true, saved: false},
    {fp: 'SHA256:cccccccccccccccccccccccc', type: 'ssh-ed25519', comment: 'fanout-old', installed: false, saved: true}], password: 'yes'};
  ctx.fetch = async (url, opts) => {
    const body = JSON.parse((opts && opts.body) || '{}');
    posts.push({url, body, headers: (opts && opts.headers) || {}});
    if (body.op === 'priv') return {ok: true, status: 200, json: async () => ({priv: '-----BEGIN OPENSSH PRIVATE KEY-----\nx\n', name: 'fanout-1'})};
    return {ok: true, status: 200, json: async () => reply};
  };
  ctx.fwm.srv = 'ab12';
  await ctx.fwkOpen();
  await flush(10);
  let kh = el('#fwkeysBody').innerHTML;
  assert(posts[0].url === 'api/servers/sshkeys' && posts[0].body.server === 'ab12' && posts[0].body.op === 'list' && !posts[0].headers['X-Fanout-Server'], '密钥接口发给主面板、带 VPS');
  assert(kh.includes('新增密钥') && kh.includes('fanout-1') && kh.includes('me@laptop &lt;x&gt;') && kh.includes('fanout-old'), '列出全部密钥（含原有的）');
  assert(kh.split('data-fwkcopy=').length - 1 === 2 && kh.split('data-fwkdl=').length - 1 === 2 && kh.split('data-fwkdel=').length - 1 === 3, '面板存了私钥的才能复制 / 下载，都能删');
  assert(kh.includes('未安装') && kh.includes('已开启'), '未安装与密码登录状态');
  await ctx.fwkAdd(null);
  await flush(10);
  assert(posts[posts.length - 1].body.op === 'add', '新增密钥');
  await ctx.fwkDel(1, null);
  await flush(10);
  assert(posts[posts.length - 1].body.op === 'del' && posts[posts.length - 1].body.fp === 'SHA256:bbbbbbbbbbbbbbbbbbbbbbbb', '删除以前的密钥');
  await ctx.fwkPw(false, null);
  await flush(10);
  assert(posts[posts.length - 1].body.op === 'password' && posts[posts.length - 1].body.on === false, '关闭密码登录');
  // 密码关着：最后一个密钥不许删
  reply = {keys: [{fp: 'SHA256:z', type: 'ssh-ed25519', comment: 'only', installed: true, saved: true}], password: 'no'};
  ctx.fwkShow(reply);
  kh = el('#fwkeysBody').innerHTML;
  assert(kh.includes('已关闭') && kh.includes('data-fwkpw="1"'), '密码已关时按钮是开启');
  const n0 = posts.length;
  await ctx.fwkDel(0, null);
  assert(posts.length === n0 && el('#toast').textContent.includes('不能删除最后一个'), '密码关着不能删最后一个密钥');
  // 没有密钥不能关密码
  ctx.fwkShow({keys: [], password: 'yes'});
  await ctx.fwkPw(false, null);
  assert(posts.length === n0 && el('#toast').textContent.includes('先新增'), '没有密钥不能关密码登录');

  // 文件管理：大目录分批渲染
  const many = [];
  for (let i = 0; i < 450; i++) many.push({name: 'f' + i, dir: false, size: 1, mtime: 0});
  ctx.fm.entries = many;
  ctx.fmRender(false);
  let lh = el('#fmList').innerHTML;
  assert(lh.split('class="fmrow"').length - 1 === 200 && lh.includes('data-fmmore') && lh.includes('更多 · 250'), '大目录先渲染 200 行 + 更多');
  ctx.fmMore();
  lh = el('#fmList').innerHTML;
  assert(lh.split('class="fmrow"').length - 1 === 400 && lh.includes('更多 · 50'), '点更多再追加 200 行');
  ctx.fmMore();
  lh = el('#fmList').innerHTML;
  assert(lh.split('class="fmrow"').length - 1 === 450 && lh.indexOf('更多 · 50') < lh.lastIndexOf('f449'), '全部渲染完');
  // 名字带首尾空格：点进去 / 改名都原样
  const urls = [];
  ctx.fetch = async (url, opts) => { urls.push({url, opts}); return {ok: true, status: 200, json: async () => ({path: '/root/ x ', parent: '/root', entries: []})}; };
  ctx.fm.server = 'local';
  ctx.fm.path = '/root';
  ctx.fm.entries = [{name: ' x ', dir: true, size: 0, mtime: 0}];
  await ctx.fmEnter(0);
  assert(urls[0].url.includes('path=%2Froot%2F+x+'), '目录名首尾空格不被去掉');
  el('#fmPath').value = '  /etc  ';
  ctx.fmGoTyped();
  await flush(5);
  assert(urls[urls.length - 1].url.includes('path=%2Fetc&') || urls[urls.length - 1].url.endsWith('path=%2Fetc'), '手输路径才去首尾空格');
  // 下载：出错的 JSON 不当文件存
  await flush(20);
  ctx.fm.path = '/root';
  ctx.fm.entries = [{name: 'big.bin', dir: false, size: 10, mtime: 0}];
  let saved = 0;
  const realSave = ctx.fmSave;
  ctx.fmSave = () => { saved++; };
  ctx.fetch = async () => ({ok: false, status: 403, headers: {get: () => 'application/json'}, json: async () => ({error: '终端已关闭'})});
  await ctx.fmDownload(0);
  assert(saved === 0 && el('#toast').textContent === '终端已关闭', '下载出错提示原因，不存文件');
  ctx.fetch = async () => ({ok: true, status: 200, headers: {get: () => 'application/json'}, json: async () => ({error: '不是文件'})});
  await ctx.fmDownload(0);
  assert(saved === 0 && el('#toast').textContent === '不是文件', '200 但返回 JSON 错误也不存');
  ctx.fmSave = realSave;

  // 终端标题栏：名字省略，按钮不被挤出屏幕
  const css = fs.readFileSync('web/admin.css', 'utf8');
  assert(/\.termbar #tvName\{[^}]*min-width:0[^}]*text-overflow:ellipsis/.test(css) && /\.termbar button\{flex:0 0 auto\}/.test(css), '终端标题栏长名字省略、按钮固定');
  // VPS 卡片「终端」：不先关 VPS 弹窗（不跳回上一级），开着的弹窗藏到终端下面，关终端后回来
  const srvJs = fs.readFileSync('web/servers.js', 'utf8');
  assert(!/closeModal\('srvbox'\);\s*openTermAuth/.test(srvJs) && /data-term[^\n]*openTermAuth\(b\.dataset\.term\)/.test(srvJs), '点「终端」不先关 VPS 弹窗');
  assert(srvJs.includes('重新加入是新身份，跨 VPS 入站选择不恢复，要重新勾选'), '删除子机确认文案写明重加入不恢复入站选择');
  assert(srvJs.includes('unpair_delivered === false') && srvJs.includes('子机未收到解除配对，它上线后还会敲门，需在子机上 reset'), '删除未送达时明确提示 reset，不只报已删除');
  assert((srvJs.match(/命令别外发/g) || []).length >= 2, '加入命令有效期旁提醒别外发（添加与切换两处）');
  const srvbox = el('#srvbox');
  srvbox.classList.add('modal'); srvbox.classList.add('open');
  const realQSA = ctx.document.querySelectorAll;
  ctx.document.querySelectorAll = (sel) => sel === '.modal.open' ? (srvbox.classList.contains('open') ? [srvbox] : [])
    : sel === '.modal.underterm' ? (srvbox.classList.contains('underterm') ? [srvbox] : []) : [];
  ctx.termCoverModals(true);
  assert(srvbox.classList.contains('underterm') && srvbox.classList.contains('open'), '开终端时 VPS 弹窗藏起来但不关');
  ctx.termCoverModals(false);
  assert(!srvbox.classList.contains('underterm') && srvbox.classList.contains('open'), '关终端后回到 VPS 弹窗');
  assert(/\.modal\.open\.underterm\{display:none\}/.test(css), '藏起来靠 underterm 样式');
  ctx.document.querySelectorAll = realQSA;
  srvbox.classList.remove('open');

  ctx.fetch = realFetch;
  ctx.confirmBox = realConfirm;
}

// ---- v1.7.12：按钮反馈（withBusy / postJSON 网络错误）+ masqRead 四种形态 ----
{
  const btn = el('#busyTestBtn');
  btn.textContent = '保存参数'; btn.disabled = false; btn.isConnected = true;
  let during = '';
  await ctx.withBusy(btn, async () => { during = btn.textContent + '/' + btn.disabled; });
  assert(during === '处理中…/true' && btn.textContent === '保存参数' && btn.disabled === false,
    'withBusy 请求期间禁用改文案、结束后恢复');
  let threw = false;
  try{ await ctx.withBusy(btn, async () => { throw new Error('boom'); }); }catch(e){ threw = true; }
  assert(threw && btn.disabled === false && btn.textContent === '保存参数', 'withBusy 抛错也恢复按钮');

  const savedFetch = ctx.fetch;
  ctx.fetch = async () => { throw new Error('network down'); };
  const d = await ctx.postJSON('/api/nodes/options', {file: 'hysteria2-1.json'});
  assert(d.error && d.error.includes('网络错误'), 'postJSON 网络异常返回 {error} 不抛错（调用方 toast 有反馈）');
  ctx.fetch = savedFetch;

  el('#nMasqOn').checked = false;
  assert(ctx.masqRead('n').spec === null, 'masqRead 关 = null（关闭删字段）');
  el('#nMasqOn').checked = true;
  el('#nMasqType').value = 'file'; el('#nMasqDir').value = '/var/www';
  assert(ctx.masqRead('n').spec.directory === '/var/www', 'masqRead 文件目录形态');
  el('#nMasqType').value = 'proxy'; el('#nMasqURL').value = 'https://example.org'; el('#nMasqRewrite').checked = true;
  const mp = ctx.masqRead('n').spec;
  assert(mp.type === 'proxy' && mp.rewrite_host === true, 'masqRead 反向代理形态');
  el('#nMasqType').value = 'string'; el('#nMasqStatus').value = '404';
  el('#nMasqContent').value = 'not found'; el('#nMasqHeaders').value = 'Content-Type: text/plain\nX-A: 1\nX-A: 2';
  const ms = ctx.masqRead('n').spec;
  assert(ms.status_code === 404 && ms.headers['X-A'].length === 2, 'masqRead 固定响应形态（Headers 多值）');
  el('#nMasqHeaders').value = '没有冒号的一行';
  assert(ctx.masqRead('n').ok === false, 'masqRead Headers 格式错时报错不提交');
  el('#nMasqOn').checked = false;
}

// ==== v1.7.15：入站链接弹窗 IPv4 / IPv6 两张卡 ====
{
  ctx.srvCur = 'local';
  const L4 = 'vless://u@1.2.3.4:443?security=reality#t', L6 = 'vless://u@[2a01:4f8::2]:443?security=reality#t-v6', LC = 'vless://u@cdn.example.com:443#c';
  responses['api/nodes/detail?file=a.json'] = {node: {tag: 'A', protocol: 'vless', links: [L4, LC]}, ipv6: '2a01:4f8::2', links_v6: [L6, '']};
  await ctx.showNodeLinks('a.json');
  let h = el('#lkbody').innerHTML;
  const cards = h.split('class="client lcard"').length - 1;
  assert(cards === 3 && h.indexOf('>IPv4<') >= 0 && h.indexOf('>IPv6<') >= 0 && h.indexOf('>IPv4<') < h.indexOf('>IPv6<'), 'IP 直连 + 有 IPv6：IPv4、IPv6 两张卡，CDN 链接一张');
  assert(h.includes('data-copy="' + L6.replace(/&/g, '&amp;') + '"') && h.split('data-lqr').length - 1 === 3, '每张卡各有复制和二维码');
  assert(!h.includes('class="lqr"'), '普通节点链接卡不再内嵌展开二维码');
  assert(el('#lktitle').textContent === '分享链接 · A', '标题用节点名');
  responses['api/nodes/detail?file=b.json'] = {node: {tag: 'B', protocol: 'vless', links: [L4]}};
  await ctx.showNodeLinks('b.json');
  h = el('#lkbody').innerHTML;
  assert(h.split('class="client lcard"').length - 1 === 1 && !h.includes('IPv6') && !h.includes('>IPv4<'), '没有 IPv6（或老版本子机没这个字段）：一张卡，不标 IPv4');
  responses['api/nodes/detail?file=c.json'] = {node: {tag: 'C', protocol: 'shadowtls', links: [L4]}};
  await ctx.showNodeLinks('c.json');
  assert(el('#lkbody').innerHTML.includes('JSON 订阅'), 'ShadowTLS 仍提示走 JSON 订阅');
  const wgLong = 'wg://203.0.113.9:51820?private_key=' + 'A'.repeat(80) + '%3D&local_address=10.66.66.2/32&mtu=1280&public_key=BBB%3D&persistent_keepalive_interval=25#wireguard';
  responses['api/nodes/detail?file=wg.json'] = {
    node: {tag: 'wireguard-1', kind: 'wireguard', protocol: 'wireguard', links: [wgLong]},
    wg_peers: [
      {name: 'wireguard-user1', address: '10.66.66.2/32', link: wgLong, conf: '[Interface]\nPrivateKey = SECRET1\n'},
      {name: 'alice', address: '10.66.66.3/32', link: wgLong.replace('10.66.66.2', '10.66.66.3'), conf: '[Interface]\nPrivateKey = SECRET2\n'},
    ],
  };
  await ctx.showNodeLinks('wg.json');
  h = el('#lkbody').innerHTML;
  assert(h.includes('wireguard-user1') && h.includes('alice') && h.includes('10.66.66.3/32'), 'WireGuard 链接弹窗按用户列 peer');
  assert((h.match(/data-wgconf-copy/g) || []).length === 2 && (h.match(/data-wgconf-dl/g) || []).length === 2,
    'WireGuard 每用户有复制/下载 .conf 按钮');
  assert(!h.includes('SECRET1') && !h.includes('SECRET2'), '.conf 全文不在页面展开');
  assert(h.includes('…') && h.includes('data-copy="wg://'), 'WireGuard 长链接截断预览、完整链接进复制');
  responses['api/nodes/detail?file=d.json'] = {error: '不存在'};
  await ctx.showNodeLinks('d.json');
  assert(el('#lkbody').innerHTML.includes('读取失败'), '读取失败写在弹窗里');
  // 真二维码库：UTF-8 备注也能编
  const qctx = vm.createContext({});
  vm.runInContext(fs.readFileSync('web/vendor/qrcode.js', 'utf8'), qctx);
  const url = ctx.qrDataURL(qctx.qrcode, 'hysteria2://pw@[2a01:4f8::2]:8443/?alpn=h3#节点-v6');
  assert(/^data:image\/gif;base64,/.test(url) && url.length > 200, '二维码生成 data URL（UTF-8）');
  const web = fs.readFileSync('web.go', 'utf8') + fs.readFileSync('web_vendor.go', 'utf8');
  assert(web.includes('id="linkbox"') && web.includes('/vendor/qrcode.js') && fs.existsSync('web/vendor/LICENSE-qrcode'), '链接弹窗与二维码库已内置');
}

// ==== v1.7.14 / v1.7.15：真浏览器 + 真 xterm.js 模拟安卓输入法事件序列 ====
// 有 chromium 时跑（无头，--dump-dom 读结果）；没有就跳过，不算失败。
// 每个序列：先点 Ctrl，再按输入法会发的顺序派发 keydown(229) / beforeinput / composition* / input，
// 合成事件不会改 textarea，按浏览器的行为手动改值；最后看发往 WebSocket 的数据。
// v1.7.15 加搜狗输入法常见序列（组字后定时器 / 下一键定稿、定稿后补一个不可取消的 insertText、删了重插）。
{
  const { spawnSync } = await import('node:child_process');
  const os = await import('node:os');
  const path = await import('node:path');
  const bin = (process.env.CHROMIUM && [process.env.CHROMIUM]) ||
    ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable'];
  const chrome = bin.find(p => { try { return fs.statSync(p).isFile(); } catch (e) { return false; } });
  if (!chrome) {
    console.log('- 跳过真浏览器输入法测试（没找到 chromium，可设 CHROMIUM=路径）');
  } else {
    const harness = String.raw`
const out = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));
function mk(){
  const box = document.createElement('div'); document.body.appendChild(box);
  const term = new Terminal({cols: 80, rows: 8}); term.open(box);
  const sent = [];
  const s = {term, enc: new TextEncoder(), ws: {readyState: 1, send: b => sent.push(new TextDecoder().decode(b))}, mod: null, imeBase: null, imeHandled: false, imeTimer: 0};
  termSess = s; term.onData(d => termInput(s, d)); term.attachCustomKeyEventHandler(e => termKeyEvent(s, e)); termImeBind(s, true); term.focus();
  return {term, s, sent, ta: term.textarea};
}
function key(ta, type, k, code, comp){
  const e = new KeyboardEvent(type, {key: k, bubbles: true, cancelable: true, isComposing: !!comp});
  Object.defineProperty(e, 'keyCode', {get: () => code}); Object.defineProperty(e, 'which', {get: () => code});
  return ta.dispatchEvent(e);
}
// 输入法提交一段字（不组字）：返回是否被取消
function commit(ta, data, cancelable){
  const ok = ta.dispatchEvent(new InputEvent('beforeinput', {inputType: 'insertText', data, cancelable, bubbles: true, composed: true}));
  if(ok || !cancelable){ ta.value += data; ta.dispatchEvent(new InputEvent('input', {inputType: 'insertText', data, bubbles: true, composed: true})); }
  return ok;
}
function delBack(ta){
  ta.dispatchEvent(new InputEvent('beforeinput', {inputType: 'deleteContentBackward', bubbles: true, cancelable: true, composed: true}));
  ta.value = ta.value.slice(0, -1);
  ta.dispatchEvent(new InputEvent('input', {inputType: 'deleteContentBackward', bubbles: true, composed: true}));
}
let compBase = 0;
function cStart(ta){ compBase = ta.value.length; ta.dispatchEvent(new CompositionEvent('compositionstart', {data: '', bubbles: true})); }
function cUpd(ta, data){
  ta.dispatchEvent(new InputEvent('beforeinput', {inputType: 'insertCompositionText', data, cancelable: false, bubbles: true, composed: true}));
  ta.value = ta.value.slice(0, compBase) + data;
  ta.dispatchEvent(new CompositionEvent('compositionupdate', {data, bubbles: true}));
  ta.dispatchEvent(new InputEvent('input', {inputType: 'insertCompositionText', data, bubbles: true, composed: true}));
}
function cEnd(ta, data){
  ta.value = ta.value.slice(0, compBase) + data;
  ta.dispatchEvent(new CompositionEvent('compositionend', {data, bubbles: true}));
}
const show = a => JSON.stringify(a);
async function run(name, want, fn){
  const t = mk();
  try{
    termSetMod(t.s, 'ctrl');
    await fn(t);
    await sleep(60);
    // 再真打一个 c（新的一下按键），必须照常发出
    key(t.ta, 'keydown', 'Unidentified', 229); commit(t.ta, 'c', true); key(t.ta, 'keyup', 'Unidentified', 229);
    await sleep(60);
    const got = t.sent.filter(x => x !== '\x1b[I' && x !== '\x1b[O');
    const w = want.concat(['c']);
    out.push({name, ok: show(got) === show(w), got: show(got), want: show(w)});
  }catch(e){ out.push({name, ok: false, got: 'throw ' + e, want: show(want)}); }
  termImeBind(t.s, false); t.term.dispose();
}
(async () => {
  const K = (ta) => key(ta, 'keydown', 'Unidentified', 229), U = (ta) => key(ta, 'keyup', 'Unidentified', 229);
  await run('Gboard 直接提交 c（beforeinput 可取消）', ['\x03'], async ({ta}) => { K(ta); commit(ta, 'c', true); U(ta); });
  await run('直接提交 c（beforeinput 不可取消）', ['\x03'], async ({ta}) => { K(ta); commit(ta, 'c', false); U(ta); });
  await run('组字 c 后立刻定稿', ['\x03'], async ({ta}) => { K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); cEnd(ta, 'c'); });
  await run('组字 c，2 秒后接着打 l 再定稿 "cl"：整段词原样发（同 CloudSSH 用掉锁定）', ['cl'], async (t0) => { const ta = t0.ta;
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(2000);
    K(ta); cUpd(ta, 'cl'); U(ta); K(ta); cEnd(ta, 'cl'); U(ta); await sleep(30); t0.s.mod = null; termSyncMods(); });
  await run('组字 c 后按回车（keydown 13）', ['\x03', '\r'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(500); cEnd(ta, 'c'); key(ta, 'keydown', 'Enter', 13); key(ta, 'keyup', 'Enter', 13); });
  await run('中文输入法：组字 c，1.5 秒后定稿 "c"', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(1500); K(ta); cEnd(ta, 'c'); U(ta); });
  await run('中文输入法：组字 c 定稿成汉字（单字也按 Ctrl 改写不了，原样发）', ['从'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(800); K(ta); cUpd(ta, 'cong'); cEnd(ta, '从'); U(ta); });
  await run('字从真 keydown(67) 到', ['\x03'], async ({ta}) => {
    key(ta, 'keydown', 'c', 67); key(ta, 'keypress', 'c', 99); key(ta, 'keyup', 'c', 67); });
  await run('没有 beforeinput（老内核）：只有 229 + input', ['\x03'], async ({ta}) => {
    K(ta); ta.value += 'c'; ta.dispatchEvent(new InputEvent('input', {inputType: 'insertText', data: 'c', bubbles: true, composed: true})); U(ta); });
  await run('没有 beforeinput：组字 c 在 compositionend 交出', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); ta.value = 'c'; ta.dispatchEvent(new CompositionEvent('compositionupdate', {data: 'c', bubbles: true})); U(ta); cEnd(ta, 'c'); });
  await run('Ctrl + d → ^D', ['\x04'], async ({ta}) => { K(ta); commit(ta, 'd', true); U(ta); });
  // ---- 搜狗输入法（安卓）常见序列 ----
  await run('搜狗：组字 c，300ms 定时器定稿', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(300); cEnd(ta, 'c'); });
  await run('搜狗：组字 c，按下一个键（l）时才定稿，l 另起组字', ['\x03', 'l'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(400);
    K(ta); cEnd(ta, 'c'); cStart(ta); cUpd(ta, 'l'); U(ta); await sleep(300); cEnd(ta, 'l'); });
  await run('搜狗：前面已有输入的字，组字 c 定稿', ['\x03'], async ({ta}) => {
    ta.value = 'ls -la\r'; K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(200); cEnd(ta, 'c'); });
  await run('搜狗：不组字，keydown 229 + 不可取消 insertText c', ['\x03'], async ({ta}) => {
    K(ta); commit(ta, 'c', false); U(ta); });
  await run('搜狗：insertText 先于 keydown 229 到', ['\x03'], async ({ta}) => {
    commit(ta, 'c', false); K(ta); U(ta); });
  await run('搜狗：229 后先 keyup，再来不可取消 insertText c', ['\x03'], async ({ta}) => {
    K(ta); U(ta); await sleep(20); commit(ta, 'c', false); });
  await run('搜狗：组字 c 后删掉再按普通字插回 c', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); cUpd(ta, ''); cEnd(ta, ''); commit(ta, 'c', false); U(ta); });
  // ---- v1.7.16：搜狗把 c 一直留在组字里，按回车才定稿（同 CloudSSH：这一轮回车只给输入法，不发 \r）----
  await run('搜狗：组字 c 不定稿，回车（keydown 229）才定稿', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(1500);
    key(ta, 'keydown', 'Enter', 229, true); cEnd(ta, 'c'); key(ta, 'keyup', 'Enter', 13); });
  await run('搜狗：组字 c 不定稿，回车（keydown 13 + isComposing）才定稿', ['\x03'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(800);
    key(ta, 'keydown', 'Enter', 13, true); key(ta, 'keypress', 'Enter', 13, true); cEnd(ta, 'c'); key(ta, 'keyup', 'Enter', 13); });
  await run('搜狗：回车定稿后，下一下回车照常发 \\r', ['\x03', '\r'], async ({ta}) => {
    K(ta); cStart(ta); cUpd(ta, 'c'); U(ta); await sleep(300);
    key(ta, 'keydown', 'Enter', 229, true); cEnd(ta, 'c'); key(ta, 'keyup', 'Enter', 13); await sleep(30);
    key(ta, 'keydown', 'Enter', 13); key(ta, 'keypress', 'Enter', 13); key(ta, 'keyup', 'Enter', 13); });
  await run('锁着 Ctrl 打出整段词：原样发、锁定用掉', ['ls'], async ({ta}) => { K(ta); commit(ta, 'ls', true); U(ta); });
  // ---- 快捷键栏：按钮拿焦点（输入框失焦、输入法收尾），click 后焦点回终端 ----
  {
    const t = mk(); const bar = document.createElement('div'); bar.id = 'termKeys'; bar.innerHTML = termBarHTML(); document.body.appendChild(bar);
    let blurred = 0; t.ta.addEventListener('blur', () => blurred++);
    const btn = bar.querySelector('[data-tk="ctrl"]');
    btn.focus(); btn.click();
    const back = document.activeElement === t.ta, lit = btn.getAttribute('aria-pressed') === 'true';
    K(t.ta); commit(t.ta, 'c', true); U(t.ta); await sleep(30);
    out.push({name: '快捷键栏 Ctrl：按钮拿焦点后回到终端，再打 c → ^C', ok: blurred === 1 && back && lit && show(t.sent.filter(x => x !== '\x1b[I' && x !== '\x1b[O')) === show(['\x03']),
      got: 'blur=' + blurred + ' back=' + back + ' lit=' + lit + ' ' + show(t.sent), want: 'blur=1 back=true lit=true ["\\u0003"]'});
    const up = bar.querySelector('[data-tk="up"]'); up.focus(); up.click();
    out.push({name: '快捷键栏 ↑：发送后焦点回到终端', ok: document.activeElement === t.ta && t.sent[t.sent.length - 1] === '\x1b[A', got: show(t.sent), want: '... "\\u001b[A"'});
    termImeBind(t.s, false); t.term.dispose(); bar.remove();
  }
  document.body.setAttribute('data-out', JSON.stringify(out));
  document.title = 'done';
})();
`;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fanout-ime-'));
    const inline = (src) => src.replace(/<\/script/gi, '<\\/script');
    const html = '<!doctype html><html><head><meta charset="utf-8"><style>' + fs.readFileSync('web/vendor/xterm.css', 'utf8') + '</style></head><body>' +
      '<script>' + inline(fs.readFileSync(process.env.XTERM_JS || 'web/vendor/xterm.js', 'utf8')) + '</script>' +
      '<script>function termViewportLater(){}function esc(x){return String(x).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",\'"\':"&quot;"})[c]);}</script>' +
      '<script>' + inline(fs.readFileSync(process.env.TERM_JS || 'web/term.js', 'utf8')) + '</script>' +
      '<script>' + harness + '</script></body></html>';
    const page = path.join(dir, 'ime.html');
    fs.writeFileSync(page, html);
    const r = spawnSync(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
      '--user-data-dir=' + path.join(dir, 'prof'), '--virtual-time-budget=30000', '--dump-dom', 'file://' + page],
      {encoding: 'utf8', timeout: 90000});
    const m = /data-out="([^"]*)"/.exec(r.stdout || '');
    if (!m) {
      assert(false, '真浏览器输入法测试没跑出结果：' + String(r.stderr || r.error || '').slice(0, 300));
    } else {
      const res = JSON.parse(m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
      for (const x of res) assert(x.ok, '真 xterm · ' + x.name + '：发出 ' + x.got + (x.ok ? '' : '，应为 ' + x.want));
    }
    fs.rmSync(dir, {recursive: true, force: true});
  }
}

// ---- v1.7.21：VPS / 设置 12 小时安全验证锁 ----
{
  const webGo21 = fs.readFileSync('web.go', 'utf8');
  assert(webGo21.includes('id="unlockbox"') && webGo21.includes('id="unlockPkGo"') && webGo21.includes('id="unlockGo"')
    && webGo21.includes('id="unlockPwSwap"') && webGo21.includes('id="unlockPkSwap"'), '验证弹窗：通行密钥主按钮 + 改用密码 / 改用通行密钥');
  assert(webGo21.includes('id="sshbox"') && webGo21.includes('id="sshedit"') && webGo21.includes('id="srvSshOpen"'), 'VPS 弹窗底部有 SSH 入口，带机器列表与编辑弹窗');
  assert(!webGo21.includes('id="tvJoin"') && webGo21.includes('id="tvMode"') && webGo21.includes('id="termCmds"'), '终端顶栏有 SSH 标记；「发送加入命令」移进常用命令（v1.7.25）');
  assert(webGo21.includes('{{JS9}}') && webGo21.includes('{{JS10}}'), '验证锁与 SSH 脚本内联进页面');
  // 手机上验证窗居中、不铺满
  assert(adminCss.includes('#unlockbox.modal{padding:20px') && adminCss.includes('#unlockbox .sheet{height:auto'), '验证窗在手机端居中小框');

  // 默认已解锁：点 VPS 直接开，不弹验证窗
  responses['api/unlock'] = { ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false };
  ctx.unlockReset();
  ctx.initServers();
  el('#srvbox').classList.remove('open');
  await ctx.unlockState(true);
  await el('#srvBtn').onclick();
  await flush(10);
  assert(el('#srvbox').classList.contains('open') && !el('#unlockbox').classList.contains('open'), '12 小时内点 VPS 直接打开，不再验证');

  // 锁上以后点 VPS：先弹验证窗，不打开 VPS（点击不会返回，验证完才继续）
  responses['api/unlock'] = { ok: true, unlocked: false, left: 0, ttl: 43200, passkey: false, totp: false };
  ctx.unlockReset();
  el('#srvbox').classList.remove('open');
  el('#unlockbox').classList.remove('open');
  el('#srvBtn').onclick();
  await flush(10);
  assert(el('#unlockbox').classList.contains('open') && !el('#srvbox').classList.contains('open'), '未验证：先弹验证窗，VPS 不打开');
  // 没绑通行密钥：直接给口令框
  assert(el('#unlockPw').hidden === false && el('#unlockPk').hidden === true, '没通行密钥：直接显示口令框');
  assert(el('#unlockPkSwapWrap').hidden === true, '没通行密钥：不显示「改用通行密钥」');
  // 口令验证：请求发给主面板（不带 X-Fanout-Server），验证完自动打开 VPS
  const fetch0 = ctx.fetch;
  let unlockReq = null;
  responses['api/unlock/password'] = { ok: true, left: 43200 };
  ctx.fetch = async (url, opts) => {
    if (String(url).includes('api/unlock/password')) unlockReq = { url: String(url), opts };
    if (String(url) === 'api/unlock') return { ok: true, status: 200, json: async () => responses['api/unlock'] };
    return fetch0(url, opts);
  };
  el('#unlockPass').value = 'secret123';
  responses['api/servers'] = { servers: [{ id: 'local', name: '本机', online: true }] };
  await ctx.unlockByPassword();
  await flush(12);
  assert(unlockReq && unlockReq.url === 'api/unlock/password', '口令验证走 api/unlock/password');
  assert(!(unlockReq.opts.headers || {})['X-Fanout-Server'], '验证请求发给主面板，不转给子机');
  assert(JSON.parse(unlockReq.opts.body).password === 'secret123', '带上口令');
  assert(!el('#unlockbox').classList.contains('open'), '验证通过关掉验证窗');
  assert(el('#srvbox').classList.contains('open'), '验证通过后自动打开原本要打开的 VPS');
  assert(el('#toast').textContent.includes('已验证'), '提示已验证');
  ctx.fetch = fetch0;

  // 绑了通行密钥：默认先给通行密钥（主按钮），可切到口令
  responses['api/unlock'] = { ok: true, unlocked: false, left: 0, ttl: 43200, passkey: true, totp: false };
  ctx.unlockReset();
  el('#unlockbox').classList.remove('open');
  await ctx.unlockState(true);
  ctx.openUnlockBox();
  await flush(5);
  assert(el('#unlockPk').hidden === false && el('#unlockPw').hidden === true, '有通行密钥：默认显示通行密钥验证');
  assert(el('#unlockHint').textContent.includes('通行密钥'), '提示说明用通行密钥');
  ctx.unlockShow('pw');
  assert(el('#unlockPw').hidden === false && el('#unlockPk').hidden === true, '「改用密码验证」切到口令框');
  assert(el('#unlockPkSwapWrap').hidden === false, '口令框下方能切回通行密钥');
  ctx.unlockShow('pk');
  ctx.unlockDone(false);

  // 开了两步验证：口令框多一个验证码输入
  responses['api/unlock'] = { ok: true, unlocked: false, left: 0, ttl: 43200, passkey: false, totp: true };
  ctx.unlockReset();
  await ctx.unlockState(true);
  ctx.openUnlockBox();
  await flush(5);
  assert(el('#unlockCodeWrap').hidden === false, '开了两步验证：口令框带验证码');
  ctx.unlockDone(false);

  // 通行密钥验证：调用 WebAuthn 断言接口
  const f2 = ctx.fetch;
  const pkCalls = [];
  responses['api/unlock/passkey/begin'] = { publicKey: { challenge: 'Y2g', rpId: 'panel.example.com', allowCredentials: [] } };
  responses['api/unlock/passkey/finish'] = { ok: true, left: 43200 };
  ctx.fetch = async (url, opts) => {
    pkCalls.push(String(url));
    if (String(url).startsWith('login/')) return { ok: false, status: 404, json: async () => ({ error: 'no' }) };
    return { ok: true, status: 200, json: async () => responses[String(url)] };
  };
  ctx.navigator = ctx.navigator || {};
  ctx.navigator.credentials = {
    get: async () => ({
      id: 'cred1', rawId: new Uint8Array([1, 2]).buffer, type: 'public-key',
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: new Uint8Array([1]).buffer, authenticatorData: new Uint8Array([1]).buffer, signature: new Uint8Array([1]).buffer },
    }),
  };
  responses['api/unlock'] = { ok: true, unlocked: false, left: 0, ttl: 43200, passkey: true, totp: false };
  ctx.unlockReset();
  await ctx.unlockState(true);
  el('#unlockbox').classList.remove('open');
  ctx.openUnlockBox();
  await flush(5);
  await ctx.unlockByPasskey();
  await flush(10);
  assert(pkCalls.includes('api/unlock/passkey/begin') && pkCalls.includes('api/unlock/passkey/finish'), '通行密钥验证走 begin / finish');
  assert(!el('#unlockbox').classList.contains('open'), '通行密钥验证通过关掉验证窗');
  ctx.fetch = f2;
}

// ---- v1.7.21：SSH 机器列表 / 表单 / 连接 / 发送加入命令 ----
{
  responses['api/unlock'] = { ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false };
  ctx.unlockReset();
  ctx.sshHosts = [
    { id: 'h1', name: '备份机', host: '1.2.3.4', port: 2222, user: 'root', auth: 'password', has_pass: true, has_key: false, host_fp: 'SHA256:abcdefghijklmnop' },
    { id: 'h2', name: '新机器', host: 'ssh.example.com', port: 22, user: 'deploy', auth: 'key', has_pass: false, has_key: true, key_id: 'local|SHA256:x', key_name: 'fanout-20261214' },
  ];
  const list = ctx.sshHosts.map(ctx.sshRowHTML).join('');
  assert(list.includes('备份机') && list.includes('root@1.2.3.4:2222'), '列表显示名称与 用户名@地址:端口');
  assert(list.includes('>密码<') || list.includes('密码'), '显示认证方式：密码');
  assert(list.includes('私钥 · fanout-20261214'), '认证方式：私钥 + 面板密钥名');
  assert(list.includes('指纹 OK') && list.includes('abc'), '已记录的主机指纹有标记');
  assert(list.includes('首次连接记录指纹'), '没记录过指纹的机器提示首次连接记录');
  assert(list.includes('data-sshconn="h1"') && list.includes('data-sshedit="h1"') && list.includes('data-sshdel="h1"'), '每台有连接 / 编辑 / 删除');
  assert(list.includes('data-sshfp="h1"') && !list.includes('data-sshfp="h2"'), '只有记过指纹的才有重置指纹');
  assert(!list.includes('>hunter'), '列表不带任何明文');
  assert(ctx.sshRowHTML({ id: 'x', name: '<b>', host: 'a"><b>', port: 22, user: 'root', auth: 'password' }).indexOf('a"><b>') < 0, '名称与地址转义');
  assert(ctx.sshAuthText({ auth: 'key', has_key: false }) === '私钥（缺失）', '私钥没了要显示出来');
  assert(ctx.sshAddrText({ user: 'u', host: 'h', port: 2200 }) === 'u@h:2200', '地址格式');

  // 表单：默认 22 / root，编辑时回填、清空密码框
  ctx.sshKeys = [{ id: 'local|SHA256:x', server: '本机', fp: 'SHA256:x', name: 'fanout-20261214' }];
  ctx.openSSHEdit('');
  assert(el('#sshPort').value === '22' && el('#sshUser').value === 'root' && el('#sshName').value === '', '添加表单：端口 22、用户名 root');
  assert(el('#sshEditHint').hidden === true && el('#sshEditHint').textContent === '', '添加表单不再写提示文案（v1.7.22 删）');
  assert(el('#sshKeyPick').innerHTML.includes('local|SHA256:x') && el('#sshKeyPick').innerHTML.includes('fanout-20261214'), '下拉列出面板密钥管理里的私钥');
  ctx.openSSHEdit('h1');
  assert(el('#sshName').value === '备份机' && el('#sshHost').value === '1.2.3.4' && el('#sshPort').value === '2222', '编辑回填');
  assert(el('#sshPass').value === '' && el('#sshEditHint').textContent.includes('留空就是不改'), '编辑时密码留空 = 不改');
  assert(el('#sshEditHint').hidden === false, '编辑时提示重新显示');
  ctx.sshAuthView('key');
  assert(el('#sshKeyPane').hidden === false && el('#sshPwPane').hidden === true, '切到私钥：显示私钥区、收起密码');
  ctx.sshAuthView('password');
  assert(el('#sshPwPane').hidden === false && el('#sshKeyPane').hidden === true, '切回密码');

  // 保存：发给主面板、私钥认证带 key_id
  const f3 = ctx.fetch;
  let saveReq = null;
  ctx.fetch = async (url, opts) => {
    if (String(url).includes('api/ssh/save')) saveReq = { url: String(url), opts, body: JSON.parse(opts.body) };
    return { ok: true, status: 200, json: async () => ({ host: {} }) };
  };
  ctx.sshHosts = [{ id: 'h1', name: '备份机', host: '1.2.3.4', port: 2222, user: 'root', auth: 'password', has_pass: true }];
  ctx.openSSHEdit('h1');
  el('#sshPass').value = '';
  await ctx.sshSave();
  await flush(5);
  assert(saveReq && saveReq.url === 'api/ssh/save' && !(saveReq.opts.headers || {})['X-Fanout-Server'], '保存发给主面板');
  assert(saveReq.body.id === 'h1' && saveReq.body.password === '' && saveReq.body.port === 2222, '编辑留空密码照原值（由服务端保持）');
  ctx.fetch = f3;

  // 连接：先换票据；开着 SSH 模式的全屏终端（顶栏给「发送加入命令」、不显示「文件」）
  class FakeWS2 {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; }
    send(d) { this.sent.push(d); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
    msg(d) { if (this.onmessage) this.onmessage({ data: d }); }
  }
  class FakeTerm2 {
    constructor() { this.cols = 80; this.rows = 24; this.out = []; }
    loadAddon() {} open() {} focus() {} dispose() {} onResize() {}
    write(d) { this.out.push(d); } reset() {} onData(fn) { this.dataFn = fn; }
  }
  const socks2 = [];
  Object.assign(ctx, { WebSocket: function (u, p) { const w = new FakeWS2(u, p); socks2.push(w); return w; }, Terminal: FakeTerm2,
    FitAddon: { FitAddon: class { fit() {} } }, TextEncoder });
  Object.assign(win, { Terminal: FakeTerm2, FitAddon: { FitAddon: class { fit() {} } }, innerWidth: 1000 });
  const f4 = ctx.fetch;
  let ticketReq = null;
  ctx.fetch = async (url, opts) => {
    if (String(url).includes('api/ssh/ticket')) { ticketReq = { url: String(url), opts, body: JSON.parse(opts.body) }; return { ok: true, status: 200, json: async () => ({ ticket: 'TK9', name: '备份机' }) }; }
    return { ok: true, status: 200, json: async () => ({ hosts: [] }) };
  };
  ctx.sshHosts = [{ id: 'h1', name: '备份机', host: '1.2.3.4', port: 2222, user: 'root', auth: 'password', has_pass: true }];
  await ctx.sshConnect('h1');
  await flush(10);
  assert(ticketReq && ticketReq.body.id === 'h1' && !(ticketReq.opts.headers || {})['X-Fanout-Server'], '连接先向主面板换票据');
  assert(socks2.length === 1 && socks2[0].protos[0] === 'fanout-ssh' && socks2[0].protos[1] === 't.TK9', 'SSH 用 fanout-ssh 子协议带票据');
  assert(String(socks2[0].url).includes('api/ssh/ws'), 'SSH 连 api/ssh/ws');
  assert(ctx.termSess && ctx.termSess.mode === 'ssh', '终端以 SSH 模式打开');
  assert(el('#tvMode').hidden === false && ctx.termCmdItems(false).some(x => x[0] === 'join'), 'SSH 模式：顶栏显示 SSH 标记，常用命令里有「发送加入命令」');
  assert(el('#tvFiles').hidden === false, 'SSH 模式也有「文件」（v1.7.22：走 SSH 那台机器的 SFTP）');
  assert(el('#tvName').textContent === '备份机', '标题是机器名');
  assert(el('#tvTabs').innerHTML.includes('data-termtab=') && el('#tvTabs').innerHTML.includes('备份机'), '标签条上出现这台机器');
  assert(ctx.termTabs.length === 1 && ctx.termTabs[0] === ctx.termSess && ctx.termSess.hostID === 'h1', '标签记着是哪台机器');

  // 发送加入命令：生成 → 确认 → 写进当前会话
  ctx.confirmBox = async () => true;
  let joinReq = null;
  ctx.fetch = async (url, opts) => {
    if (String(url).includes('api/servers/join/urls')) return { ok: true, status: 200, json: async () => ({ urls: ['https://p.example.com:2053'] }) };
    if (String(url).includes('api/servers/join')) { joinReq = JSON.parse(opts.body); return { ok: true, status: 200, json: async () => ({ cmd: 'curl -fsSL https://x/install.sh | bash -s -- --join TOKEN' }) }; }
    return { ok: true, status: 200, json: async () => ({}) };
  };
  socks2[0].open();
  clearToast();
  await ctx.termCmdTap('join'); // v1.7.25：从常用命令里点
  await flush(10);
  assert(joinReq && joinReq.urls[0] === 'https://p.example.com:2053', '用当前访问地址生成加入命令');
  const sentAll = socks2[0].sent.map(x => (typeof x === 'string' ? x : new TextDecoder().decode(x))).join('');
  assert(sentAll.includes('--join TOKEN') && sentAll.endsWith('\r'), '命令直接写进当前 SSH 会话执行');
  assert(el('#toast').textContent.includes('已发送'), '提示已发送');

  // 普通终端模式：没有「发送加入命令」，保留「文件」
  ctx.termTarget = 'local';
  await ctx.openTerm('tkz', '本机');
  await flush(5);
  assert(!ctx.termCmdItems(false).some(x => x[0] === 'join') && el('#tvFiles').hidden === false && el('#tvMode').hidden === true, '普通终端：没有发送加入命令，有文件按钮');
  ctx.termClose();
  ctx.fetch = f4;
}

// ---- v1.7.22：多台终端会话（网页终端 + SSH）同时连着，标签条切换、各自独立关闭、收起再展开 ----
{
  responses['api/unlock'] = {ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false};
  ctx.unlockReset();
  const socks = [];
  class FakeWS {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(d); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
    msg(d) { if (this.onmessage) this.onmessage({data: d}); }
    drop() { this.readyState = 3; if (this.onclose) this.onclose(); }
  }
  class FakeTerm {
    constructor() { this.cols = 80; this.rows = 24; this.out = []; this.resets = 0; }
    loadAddon() {} open(el) { this.el = el; } focus() {} blur() {} dispose() { this.dead = true; }
    onResize() {} write(d) { this.out.push(d); } reset() { this.resets++; } onData(fn) { this.dataFn = fn; }
    refresh() {} attachCustomKeyEventHandler() {} hasSelection() { return false; }
  }
  const FA = {FitAddon: class { fit() {} proposeDimensions() { return {cols: 80, rows: 24}; } }};
  Object.assign(ctx, {WebSocket: FakeWS, Terminal: FakeTerm, FitAddon: FA, TextEncoder});
  Object.assign(win, {Terminal: FakeTerm, FitAddon: FA, innerWidth: 1000, addEventListener: () => {}, removeEventListener: () => {}});

  ctx.termClose();
  ctx.termTabs.slice().forEach(s => ctx.termDropTab(s, false));
  assert(ctx.termTabs.length === 0 && el('#termView').hidden === true, '起点：没有会话，终端收起');

  // 两台 SSH 机器各开一个标签
  const f5 = ctx.fetch;
  ctx.fetch = async (url) => {
    if (String(url).includes('api/ssh/ticket')) {
      const id = JSON.parse(arguments[1] ? arguments[1].body : '{}').id;
      return {ok: true, status: 200, json: async () => ({ticket: 'T-' + id, name: id === 'hA' ? '东京' : '大阪'})};
    }
    return {ok: true, status: 200, json: async () => ({})};
  };
  const sA = await ctx.openTerm('tkA', '东京', null, {mode: 'ssh', hostID: 'hA'});
  const sB = await ctx.openTerm('tkB', '大阪', null, {mode: 'ssh', hostID: 'hB'});
  await flush(5);
  assert(ctx.termTabs.length === 2 && socks.length === 2, '两台各一条会话，不是互相挤掉');
  assert(ctx.termSess === sB && el('#tvName').textContent === '大阪', '后开的那个是当前标签');
  const bar = el('#tvTabs').innerHTML;
  assert(bar.includes('东京') && bar.includes('大阪') && (bar.split('data-termtab=').length - 1) === 2, '标签条列出两台');
  assert(!el('#tvTabs').hidden && bar.includes('data-termtabx='), '标签条可见、每个带关闭');
  // 容器：两个 xterm 容器都在 #termBox 里，只显示当前那个
  assert(ctx.termTabs.every(s => s.box) && ctx.termTabs.filter(s => !s.box.hidden).length === 1 && sB.box.hidden === false, '只显示当前标签的终端，其他藏着');
  assert(sA.term !== sB.term && sA.ws !== sB.ws, '各有自己的 xterm 与 WebSocket');

  socks[0].open(); socks[0].msg('{"t":"sess","id":"S-A"}');
  socks[1].open(); socks[1].msg('{"t":"sess","id":"S-B"}');
  assert(sA.token === 'S-A' && sB.token === 'S-B', '两台的会话令牌各自记着');

  // 切回第一台：不重连、不关任何会话
  ctx.termActivate(sA, false);
  assert(ctx.termSess === sA && el('#tvName').textContent === '东京' && sA.box.hidden === false && sB.box.hidden === true, '点标签切到那台');
  assert(socks.length === 2 && socks.every(w => w.readyState === 1), '切换不新建连接，两条都还连着');
  assert(!socks[1].sent.includes('{"t":"close"}'), '切走不等于关闭');

  // SSH 列表：已连接的那台给「切回」，没连的给「连接」
  ctx.sshHosts = [{id: 'hA', name: '东京', host: '1.2.3.4', port: 22, user: 'root', auth: 'password', has_pass: true, host_fp: 'SHA256:aaa'},
    {id: 'hC', name: '新加坡', host: '5.6.7.8', port: 22, user: 'root', auth: 'password', has_pass: true}];
  ctx.renderSSHBox();
  const sh = el('#sshList').innerHTML;
  assert(sh.includes('data-sshgo="hA"') && sh.includes('已连接') && !sh.includes('data-sshgo="hC"'), '已连接的那台标出来、给切回');
  assert(sh.includes('data-sshconn="hA"') && sh.includes('data-sshconn="hC"'), '两台都还能再连一个 / 新连');
  assert(ctx.termOnline('ssh', 'hA') === sA && ctx.termOnline('ssh', 'hC') === null, '按机器 id 找得到已连的标签');
  ctx.sshGo('hA');
  assert(ctx.termSess === sA && el('#termView').hidden === false, '列表「切回」直接切过去');

  // 文件按钮跟着当前标签走：SSH 走 /api/ssh/files，普通终端走 /api/term/files
  ctx.fmOpen();
  assert(ctx.fm.ssh === 'S-A' && ctx.fm.name === '东京', 'SSH 标签的文件管理用这条会话');
  assert(ctx.fmURL('list', {path: '/root'}) === 'api/ssh/files/list?ssh=S-A&path=%2Froot', 'SSH 文件接口带会话令牌');
  ctx.termActivate(sB, false);
  ctx.fmOpen();
  assert(ctx.fmURL('read', {path: '/etc/hosts'}) === 'api/ssh/files/read?ssh=S-B&path=%2Fetc%2Fhosts', '换标签后文件操作跟着换机器');
  ctx.fm.ssh = '';

  // 网页终端也开一个：跟 SSH 一起在标签条里
  let termTicketReq = null;
  ctx.fetch = async (url, opts) => {
    if (String(url).includes('api/term/ticket')) { termTicketReq = JSON.parse(opts.body); return {ok: true, status: 200, json: async () => ({ticket: 'TK-P', name: '香港'})}; }
    return {ok: true, status: 200, json: async () => ({})};
  };
  await ctx.openTermAuth('ab12');
  await flush(5);
  const sP = ctx.termSess;
  assert(termTicketReq && termTicketReq.server === 'ab12' && sP.mode === 'term' && ctx.termTabs.length === 3, '网页终端也作为一个标签接进来');
  assert(!ctx.termCmdItems(false).some(x => x[0] === 'join') && el('#tvMode').hidden === true && el('#tvFiles').hidden === false, '普通终端：没有 SSH 标记、有文件');
  ctx.fmOpen();
  assert(ctx.fmURL('list', {path: '/root'}) === 'api/term/files/list?server=ab12&path=%2Froot', '普通终端仍走面板 / 子机文件接口');
  // 同一台再点一次「终端」：接回那个标签，不重开
  const nSock = socks.length;
  await ctx.openTermAuth('ab12');
  assert(socks.length === nSock && ctx.termSess === sP, '同一台再开是切回去，不重开一条');

  // 切到 SSH 标签：顶栏换成 SSH 的按钮
  ctx.termActivate(sA, false);
  assert(ctx.termCmdItems(false).some(x => x[0] === 'join') && el('#tvMode').hidden === false, '切回 SSH：发送加入命令又出来');

  // 关闭当前这一个：只关它，别的照旧
  const before = socks.length;
  ctx.termCloseTab(sA);
  assert(socks[0].sent.includes('{"t":"close"}'), '关的是当前这个会话');
  assert(ctx.termTabs.length === 2 && ctx.termSess !== sA && ctx.termSess !== null, '关掉后切到相邻标签');
  assert(socks[1].readyState === 1 && !socks[1].sent.includes('{"t":"close"}'), '别的会话不受影响');
  assert(ctx.termOnline('ssh', 'hA') === null && ctx.termOnline('ssh', 'hB') === sB, '关掉的那台不再算已连接');

  // 收起：会话都留着，右下角浮出入口；展开后还在
  ctx.termCollapse();
  assert(el('#termView').hidden === true && ctx.termTabs.length === 2, '收起只是藏起来，会话都留着');
  assert(el('#termFloat').hidden === false, '收起后右下角有入口');
  assert(socks[1].readyState === 1, '收起后连接不断');
  ctx.termReopen();
  assert(el('#termView').hidden === false && el('#termFloat').hidden === true && ctx.termSess, '点入口回到终端');
  termTicketReq = null;

  // 全关：最后一个关掉整个终端收起
  ctx.termCloseTab(ctx.termSess);
  ctx.termCloseTab(ctx.termSess);
  assert(ctx.termTabs.length === 0 && el('#termView').hidden === true && el('#termFloat').hidden === true, '全部关完收起终端');
  assert(el('#tvTabs').hidden === true && el('#tvTabs').innerHTML === '', '没有会话时标签条不占地方');
  ctx.fetch = f5;
}

// ---- v1.7.22：刷新页面后把所有终端标签一起接回来 ----
{
  responses['api/unlock'] = {ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false};
  ctx.unlockReset();
  const socks = [];
  class FakeWS2 {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(d); }
    close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
    msg(d) { if (this.onmessage) this.onmessage({data: d}); }
    drop() { this.readyState = 3; if (this.onclose) this.onclose(); }
  }
  class FakeTerm2 {
    constructor() { this.cols = 80; this.rows = 24; this.out = []; this.resets = 0; }
    loadAddon() {} open() {} focus() {} blur() {} dispose() {} onResize() {}
    write(d) { this.out.push(d); } reset() {} onData(fn) { this.dataFn = fn; } refresh() {}
    attachCustomKeyEventHandler() {} hasSelection() { return false; }
  }
  const FA2 = {FitAddon: class { fit() {} proposeDimensions() { return {cols: 80, rows: 24}; } }};
  Object.assign(ctx, {WebSocket: FakeWS2, Terminal: FakeTerm2, FitAddon: FA2, TextEncoder});
  Object.assign(win, {Terminal: FakeTerm2, FitAddon: FA2});

  ctx.termTabs.slice().forEach(s => ctx.termDropTab(s, false));
  ctx.termStore().setItem('fanoutTerm', JSON.stringify({
    server: 'local', name: '大阪', token: 'R-B', mode: 'ssh', host: 'hB',
    tabs: [{id: 101, server: 'local', name: '东京', token: 'R-A', mode: 'ssh', host: 'hA'},
      {id: 102, server: 'ab12', name: '香港', token: 'R-C', mode: 'term', host: ''},
      {id: 103, server: 'local', name: '大阪', token: 'R-B', mode: 'ssh', host: 'hB'}],
  }));
  await ctx.termResumeSaved();
  await flush(10);
  assert(ctx.termTabs.length === 3, '刷新后三个标签都接回来');
  assert(ctx.termTabs.filter(s => s.mode === 'ssh').length === 2, 'SSH 标签按类型还原');
  assert(socks.length === 3 && socks.every(w => w.protos[1].startsWith('r.')), '每个标签带自己的令牌续连');
  assert(socks.map(w => w.protos[1]).sort().join(',') === 'r.R-A,r.R-B,r.R-C', '令牌与标签一一对应');
  assert(ctx.termSess && ctx.termSess.name === '大阪', '回到刚才当前的那个标签');
  // 会话已经不在了：那个标签自动拿掉，不留在那儿
  socks.find(w => w.protos[1] === 'r.R-A').msg('{"t":"gone"}');
  assert(ctx.termTabs.length === 2 && !ctx.termTabs.some(s => s.name === '东京'), '接不回来的标签自动拿掉');
  ctx.termTabs.slice().forEach(s => ctx.termDropTab(s, false));
}

// ---- v1.7.23：新终端选择器（VPS + SSH 两组）、SSH 页也能开 VPS、藏在终端下的弹窗能再打开 ----
{
  responses['api/unlock'] = {ok: true, unlocked: true, left: 43200, ttl: 43200, passkey: false, totp: false};
  ctx.unlockReset();
  const socks = [];
  class FakeWS3 {
    constructor(url, protos) { this.url = url; this.protos = protos; this.readyState = 0; this.sent = []; socks.push(this); }
    send(d) { this.sent.push(d); } close() { this.readyState = 3; }
    open() { this.readyState = 1; if (this.onopen) this.onopen(); }
    msg(d) { if (this.onmessage) this.onmessage({data: d}); }
  }
  class FakeTerm3 {
    constructor() { this.cols = 80; this.rows = 24; }
    loadAddon() {} open() {} focus() {} blur() {} dispose() {} onResize() {}
    write() {} reset() {} onData() {} refresh() {} attachCustomKeyEventHandler() {} hasSelection() { return false; }
  }
  const FA3 = {FitAddon: class { fit() {} proposeDimensions() { return {cols: 80, rows: 24}; } }};
  Object.assign(ctx, {WebSocket: FakeWS3, Terminal: FakeTerm3, FitAddon: FA3, TextEncoder});
  Object.assign(win, {Terminal: FakeTerm3, FitAddon: FA3});
  ctx.termTabs.slice().forEach(s => ctx.termDropTab(s, false));

  ctx.srvList = [
    {id: 'local', name: '本机', online: true, info: {terminal: true}},
    {id: 'ab12', name: '香港', online: true, info: {terminal: true}, rev: true, via: 'rev'},
    {id: 'cd34', name: '东京', online: false, info: {terminal: true}},
    {id: 'ef56', name: '大阪', online: true, info: {terminal: false}},
  ];
  ctx.sshHosts = [{id: 'h1', name: '备份机', host: '1.2.3.4', port: 22, user: 'root', auth: 'password', has_pass: true}];
  const posts = [];
  const f6 = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    const u = String(url);
    const body = opts && opts.body ? JSON.parse(opts.body) : null;
    if (body) posts.push([u, body]);
    if (u.includes('api/term/ticket')) return {ok: true, status: 200, json: async () => ({ticket: 'TK-' + body.server, name: body.server})};
    if (u.includes('api/ssh/ticket')) return {ok: true, status: 200, json: async () => ({ticket: 'TS-' + body.id, name: '备份机'})};
    if (u.includes('api/unlock')) return {ok: true, status: 200, json: async () => responses['api/unlock']};
    return {ok: true, status: 200, json: async () => ({})};
  };

  // 先从 VPS 卡片开一个网页终端
  await ctx.openTermAuth('ab12');
  await flush(40);
  assert(ctx.termTabs.length === 1 && ctx.termSess.server === 'ab12', 'VPS 卡片开了一个终端');
  assert(el('#tvTabs').innerHTML.includes('data-termadd'), '标签条有「＋」');

  // 「＋」：选择器里 VPS 与 SSH 两组都有
  await ctx.openTermPick();
  await flush(40);
  assert(el('#termpick').classList.contains('open'), '「＋」打开新终端选择器');
  const v = el('#tpVps').innerHTML, h = el('#tpSsh').innerHTML;
  assert(v.includes('data-tpid="local"') && v.includes('data-tpid="ab12"') && v.includes('本机') && v.includes('香港'), 'VPS 组列出本机与子机');
  assert(h.includes('data-tpk="ssh"') && h.includes('data-tpid="h1"') && h.includes('root@1.2.3.4:22'), 'SSH 组列出 SSH 机器');
  assert(/data-tpnew="1" data-tpk="vps" data-tpid="cd34" disabled/.test(v) && v.includes('离线'), '离线的 VPS 不能点');
  assert(/data-tpid="ef56" disabled/.test(v) && v.includes('终端未开'), '终端没开的 VPS 不能点');
  assert(v.includes('已连 1') && /data-tpgo="1" data-tpk="vps" data-tpid="ab12"/.test(v) && v.includes('新开'), '已连着的那台：切回 + 新开');

  // 选 VPS：同一台也新开一个会话
  const n0 = socks.length;
  ctx.termPickGo('vps', 'ab12', true);
  await flush(40);
  assert(!el('#termpick').classList.contains('open'), '选了就关选择器');
  assert(ctx.termTabs.length === 2 && socks.length === n0 + 1 && ctx.termTabs.filter(s => s.server === 'ab12').length === 2, '同一台 VPS 再开一个独立会话');
  // 选 SSH：再开一个 SSH 标签，前面的照旧
  ctx.termPickGo('ssh', 'h1', true);
  await flush(40);
  assert(ctx.termTabs.length === 3 && ctx.termSess.mode === 'ssh' && ctx.termSess.hostID === 'h1', '选 SSH 机器开 SSH 标签');
  // 选 VPS 本机
  ctx.termPickGo('vps', 'local', true);
  await flush(40);
  assert(ctx.termTabs.length === 4 && ctx.termSess.server === 'local' && ctx.termSess.mode === 'term', '再选本机也能开');
  // 切回
  const first = ctx.termTabs[0];
  ctx.termPickGo('vps', 'ab12', false);
  assert(ctx.termSess === first && ctx.termTabs.length === 4, '「切回」不新开');

  // 已结束的标签：VPS 卡片「终端」不切回死标签，而是新开
  first.over = true;
  const n1 = ctx.termTabs.length;
  ctx.termTabs.filter(s => s.server === 'ab12').forEach(s => { s.over = true; });
  await ctx.openTermAuth('ab12');
  await flush(40);
  assert(ctx.termTabs.length === n1 + 1 && ctx.termSess.server === 'ab12' && !ctx.termSess.over, '已断开的标签不算，点「终端」重新开');

  // SSH 页：上面也有 VPS 组，点了直接开
  ctx.renderSSHBox();
  assert(el('#sshVps').innerHTML.includes('data-tpk="vps"') && el('#sshVps').innerHTML.includes('香港'), 'SSH 页也列出 VPS');
  assert(el('#sshList').innerHTML.includes('data-sshconn="h1"'), 'SSH 页照旧列出 SSH 机器');

  // 终端盖住的弹窗（underterm）再打开要显出来（之前点了没反应）
  const sb = el('#sshbox');
  sb.classList.add('open'); sb.classList.add('underterm');
  ctx.openModal('sshbox');
  assert(sb.classList.contains('open') && !sb.classList.contains('underterm'), '被终端盖住的弹窗再次打开会显出来');
  sb.classList.remove('open');

  ctx.termTabs.slice().forEach(s => ctx.termDropTab(s, false));

  // ---- 连接方式：直连 ⇄ 反向 ----
  ctx.srvList = [
    {id: 'ab12', name: '香港', online: true, rev: true, host: '', port: 0},
    {id: 'gh78', name: '首尔', online: true, rev: false, host: '9.9.9.9', port: 24999},
  ];
  responses['api/servers/join/urls'] = {urls: ['https://p.example.com']};
  ctx.fetch = async (url, opts) => {
    const u = String(url);
    const body = opts && opts.body ? JSON.parse(opts.body) : null;
    if (body) posts.push([u, body]);
    if (u.includes('api/servers/join/urls')) return {ok: true, status: 200, json: async () => ({urls: ['https://p.example.com']})};
    if (u.includes('api/servers/rev')) {
      if (body.off) return {ok: true, status: 200, json: async () => ({ok: true, rev: false})};
      if (body.id === 'gh78') return {ok: true, status: 200, json: async () => ({ok: true, cmd: "bash <(curl -fsSL x) --join 'fanout-join:abc'", expires: 1})};
    }
    return {ok: true, status: 200, json: async () => ({})};
  };
  ctx.openSrvRev('ab12');
  assert(el('#srvrev').classList.contains('open') && el('#srTitle').textContent.includes('香港'), '打开连接方式');
  assert(el('#srDirectPane').hidden === false && el('#srRevPane').hidden === true && el('#srGo').textContent === '切到直连', '反向的 VPS 默认停在直连');
  posts.length = 0;
  await ctx.srvRevGo(el('#srGo'));
  const p1 = posts.find(p => p[0].includes('api/servers/rev'));
  assert(p1 && p1[1].off === true && p1[1].host === '' && p1[1].port === 0 && p1[1].id === 'ab12', '反向切直连：地址端口留空 = 自动');
  assert(!el('#srvrev').classList.contains('open'), '切好关窗');

  ctx.openSrvRev('gh78');
  await flush(40);
  assert(el('#srRevPane').hidden === false && el('#srGo').textContent === '切到反向', '直连的 VPS 默认停在反向');
  el('#srUrls').innerHTML = '';
  const qsa = ctx.document.querySelectorAll;
  ctx.document.querySelectorAll = (sel) => sel === 'input[name="srvRevSet"]' ? [{checked: true, value: 'https://p.example.com'}] : [];
  posts.length = 0;
  await ctx.srvRevGo(el('#srGo'));
  const p2 = posts.find(p => p[0].includes('api/servers/rev'));
  assert(p2 && !p2[1].off && p2[1].urls[0] === 'https://p.example.com', '直连切反向推主面板地址');
  assert(el('#srCmdWrap').hidden === false && el('#srCmd').textContent.includes('--join'), '老子机：显示加入命令');
  ctx.document.querySelectorAll = qsa;
  ctx.srvRevView('direct');
  assert(el('#srGo').disabled === true && el('#srGo').textContent === '当前', '只有直连的点直连：当前');
  ctx.fetch = f6;
}

// ---- WARP 节点（v1.7.29；v1.7.72 精简列表卡片 + 管理弹窗）----
{
  const baseW1 = {id: 'w1', name: 'WARP', type: 'wireguard', endpoint: '162.159.192.6:2408',
    created_at: '2026-12-16 17:30:00', account_type: 'free', has_license: false, revocable: true,
    link: 'wg://162.159.192.6:2408?private_key=AAA%3D&local_address=172.16.0.2/32#WARP',
    json: '{"type":"wireguard"}'};
  const baseW2 = {id: 'w2', name: 'WARP-MASQUE', type: 'masque', endpoint: '162.159.198.2:443',
    created_at: '2026-12-16 17:31:00', account_type: 'unlimited', has_license: true,
    link: 'masque://BBB%3D@162.159.198.2:443?transport=h3#WARP-MASQUE',
    json: '{"type":"masque-client"}', throne: 'throne://add/eyJ0eXBlIjoibWFzcXVlIn0'};
  const baseW3 = {id: 'w3', name: 'WARP-ZT', type: 'masque', zerotrust: true, team: 'myteam',
    endpoint: '162.159.197.2:443', created_at: '2026-12-16 17:32:00', account_type: 'free',
    has_license: false, link: 'masque://CCC%3D@162.159.197.2:443?transport=h3#WARP-ZT',
    json: '{"type":"masque-client"}', throne: 'throne://add/eyJ0eXBlIjoiWlQifQ'};
  const mkNodes = (o1, o2) => [Object.assign({}, baseW1, o1 || {}), Object.assign({}, baseW2, o2 || {})];
  // 第三方端点接口（内置快照形态：24/1/12/4）
  const epItem = (endpoint, country) => ({endpoint, country});
  const warpEpGroups = {
    warp_ipv6: [
      ...Array.from({length: 8}, (_, i) => epItem('[2602:fc59:b0:64::a29f:c60' + i + ']:443', '美国')),
      ...Array.from({length: 6}, (_, i) => epItem('[2001:67c:2b0:db32::a29f:c60' + i + ']:443', '芬兰')),
      ...Array.from({length: 4}, (_, i) => epItem('[2001:67c:2960:6464::a29f:c60' + i + ']:443', '德国')),
      epItem('[2a00:1098:2c::5:a29f:c602]:443', '英国'), epItem('[2a00:1098:2c::5:a29f:c702]:443', '英国'),
      epItem('[2a00:1098:2b::1:a29f:c602]:443', '荷兰'), epItem('[2a00:1098:2b::1:a29f:c702]:443', '荷兰'),
      epItem('[2402:4e20:b00b:7fff:64:ff9b:a29f:c602]:443', '大马'),
      epItem('[2402:4e20:b00b:7fff:64:ff9b:a29f:c702]:443', '大马'),
    ],
    warp_ipv4: [epItem('47.236.6.10:8883', '新加坡')],
    zt_ipv6: Array.from({length: 12}, (_, i) => epItem('[2602:fc59:b0:64::a29f:c50' + (i % 10) + ']:443', '美国')),
    zt_ipv4: [epItem('103.192.212.176:443', '日本'), epItem('158.101.89.186:443', '日本'),
      epItem('152.175.4.12:65534', '香港'), epItem('152.175.4.12:65535', '香港')],
  };
  warpEpGroups.warp_ipv6[0] = epItem('[2602:fc59:b0:64::a29f:c602]:443', '美国');
  responses['api/warp/endpoints'] = {groups: warpEpGroups, updated_at: 0, total: 41, builtin: true, stale: false, masque_total: 41, nat64_total: 33};
  responses['api/warp/endpoints/update'] = {groups: warpEpGroups, updated_at: 1766300000, total: 41, builtin: false, stale: false, masque_total: 41, nat64_total: 33};

  ctx.renderWarp(mkNodes());
  const warpHTML = el('#warpnodes').innerHTML;
  assert(el('#wcount').textContent.includes('2'), 'WARP 节点数量统计');
  assert((warpHTML.match(/class="card lcard warpcard"/g) || []).length === 2, 'WARP 列表卡片使用精简 .warpcard');
  assert(warpHTML.includes('WireGuard') && warpHTML.includes('MASQUE'), 'WARP 卡片标注两种类型');
  assert(warpHTML.includes('WARP+') && warpHTML.includes('免费版'), 'WARP 卡片显示账号类型');
  assert(warpHTML.includes('<div class="sub">162.159.192.6:2408 · 2026-12-16 17:30:00</div>'),
    'WARP 卡片第二行只显示 endpoint · created_at');
  assert((warpHTML.match(/data-wact="manage"/g) || []).length === 2 && (warpHTML.match(/>管理</g) || []).length === 2,
    '每张 WARP 卡片有「管理」按钮');
  assert(warpHTML.includes('data-warp="w1"') && warpHTML.includes('data-link="wg://162.159.192.6:2408'),
    'WARP 卡片保留完整 data-link 供二维码/复制');
  assert(!warpHTML.includes('class="share"') && !warpHTML.includes('wacts') &&
    !warpHTML.includes('wprobe') && !warpHTML.includes('wrow'), 'WARP 卡片不再铺长链接框、多排按钮与内嵌测速区');
  for(const t of ['改 endpoint', '优选 endpoint', '重新生成', '删除', '复制 Throne 链接', '复制 JSON'])
    assert(!warpHTML.includes('>' + t + '<'), 'WARP 卡片不再直接放操作按钮：' + t);
  assert(!warpHTML.includes('class="lqr"') && (warpHTML.match(/data-lqr="1"/g) || []).length === 2 &&
    warpHTML.includes('data-qrtitle="WARP WireGuard"') &&
    warpHTML.includes('data-qrtitle="WARP-MASQUE MASQUE"'), 'WARP 卡片二维码图标走现有弹窗（带名称/类型）');
  assert((warpHTML.match(/data-wact="link"/g) || []).length === 2 && warpHTML.includes('title="复制链接"'),
    'WARP 卡片有复制链接图标');

  const warpCss = fs.readFileSync('web/admin.css', 'utf8');
  assert(warpCss.includes('.card.warpcard .warpacts{margin-left:auto') &&
    warpCss.includes('.card.warpcard .warpacts button.icon{width:30px'), 'WARP 精简卡片右侧图标与「管理」按钮样式');
  assert(!warpCss.includes('.card .wrow') && !warpCss.includes('.card .wacts') && !warpCss.includes('.card .wprobe'),
    '旧 WARP 卡片三行按钮与内嵌测速区样式已清理');
  assert(warpCss.includes('#warpmanage.modal{padding:20px;align-items:center;justify-content:center}') &&
    warpCss.includes('#warpmanage .sheet{width:min(520px,calc(100vw - 32px));height:auto;max-height:86vh;max-height:86svh;min-height:0;border-radius:10px;border:1px solid var(--line)}') &&
    warpCss.includes('#warpmanage .sheet .body{flex:1 1 auto;min-height:0;overflow-y:auto'),
    'WARP 管理弹窗对齐手机端非 VPS 弹窗（居中、内部滚动）');
  assert(warpCss.includes('#warpmanage .sheet .body>.fgrp{border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:12px;margin:0}') &&
    warpCss.includes('#warpmanage .wmep{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:6px;align-items:center}') &&
    warpCss.includes('#warpmanage .wprobe .wpclose{'), 'WARP 管理弹窗分组卡、手改+优选同排与「收起」按钮样式');

  const webGoWarp = fs.readFileSync('web.go', 'utf8');
  assert(!webGoWarp.includes('不经过这台服务器'), 'WARP 区无说明提示行');
  assert(!webGoWarp.includes('Throne 式生成') && webGoWarp.includes('id="qrbox"') &&
    webGoWarp.includes('data-close="qrbox"'), 'WARP 区文案无「Throne 式生成」，二维码弹窗已内置');
  const wmBlock = webGoWarp.slice(webGoWarp.indexOf('id="warpmanage"'), webGoWarp.indexOf('id="fwmanage"'));
  assert(wmBlock.length > 500 && wmBlock.includes('id="wmTitle"') && wmBlock.includes('id="wmEndpoint"') &&
    wmBlock.includes('id="wmProbe"') && wmBlock.includes('id="wmProbeHint"') && wmBlock.includes('id="wmProbeList"'),
    '有 WARP 管理弹窗 #warpmanage（输入框/测速区/结果区）');
  for(const t of ['节点信息与导出', 'Endpoint（手改 + 优选）', '绑定 WARP+ license', '维护操作'])
    assert(wmBlock.includes(t), 'WARP 管理弹窗有分组：' + t);
  for(const a of ['link', 'qr', 'throne', 'json', 'epsave', 'probe', 'probeclose', 'license', 'regen', 'delete'])
    assert(wmBlock.includes('data-wmact="' + a + '"'), 'WARP 管理弹窗含按钮：' + a);
  assert(wmBlock.includes('id="wmLicenseWrap"') && wmBlock.includes('<input type="password" id="wmLicense"'),
    '管理弹窗补绑 license 输入框为 password 型');
  const warpBoxBlock = webGoWarp.slice(webGoWarp.indexOf('id="warpbox"'), webGoWarp.indexOf('id="warpsubbox"'));
  assert(warpBoxBlock.includes('id="warpLicense" type="password"') &&
    warpBoxBlock.includes('id="warpGo"') && warpBoxBlock.includes('id="warpType"') &&
    warpBoxBlock.includes('id="warpName"'), '生成弹窗 license 输入框为 password 型，类型/名称/生成按钮齐全');
  assert(warpCss.includes('.badge.ztbadge{max-width:min(230px,58vw);overflow:hidden;text-overflow:ellipsis') &&
    warpCss.includes('.card.warpcard .top>.badge{flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis}'),
    '长团队名徽标截断不撑爆手机卡片');
  assert(wmBlock.includes('>收起<') && wmBlock.includes('data-wmact="probeclose"'), '管理弹窗测速区右上角有「收起」按钮');
  assert(wmBlock.includes('data-close="warpmanage"') && wmBlock.includes('>关闭<'), '管理弹窗底部关闭按钮');
  // 出口订阅：维护行最左 [订阅链接] [重新生成] [删除]，分步小窗默认全选、默认关闭
  const maintAt = wmBlock.indexOf('wmmaint');
  const subAt = wmBlock.indexOf('data-wmact="sub"', maintAt);
  const regenAt = wmBlock.indexOf('data-wmact="regen"', maintAt);
  const delAt = wmBlock.indexOf('data-wmact="delete"', maintAt);
  assert(maintAt >= 0 && subAt > maintAt && subAt < regenAt && regenAt < delAt &&
    wmBlock.includes('>订阅链接<'), '维护行顺序：订阅链接（最左）/ 重新生成 / 删除');
  // v1.7.87：WARP 订阅拆成 VPN Gate / WARP端点 两组独立订阅，顶部两个大标签切换
  const subBlock = webGoWarp.slice(webGoWarp.indexOf('id="warpsubbox"'), webGoWarp.indexOf('id="warpztbox"'));
  const vtabAt = subBlock.indexOf('id="warpSubTabVPNGate"');
  const etabAt = subBlock.indexOf('id="warpSubTabEndpoints"');
  const enAt = subBlock.indexOf('id="warpSubEnabled"');
  const domAt = subBlock.indexOf('<select id="warpSubDomain"');
  const hintAt = subBlock.indexOf('id="warpSubDomainHint"');
  const warpNameAt = subBlock.indexOf('id="warpSubWarpName"');
  const statusAt = subBlock.indexOf('id="warpSubStatus"');
  const urlAt = subBlock.indexOf('id="warpSubURL"');
  const noteAt = subBlock.indexOf('id="warpSubNote"');
  assert(subBlock.includes('<h2>WARP 订阅</h2>'), '订阅小窗标题为 WARP 订阅');
  assert(vtabAt >= 0 && etabAt > vtabAt && etabAt < enAt &&
    subBlock.includes('data-wsubtab="vpngate">VPN Gate</button>') &&
    subBlock.includes('data-wsubtab="endpoints">WARP端点</button>'),
    '弹窗 body 最顶部有两个标签按钮：VPN Gate / WARP端点');
  assert(enAt >= 0 && enAt < domAt && domAt < hintAt && hintAt < warpNameAt && warpNameAt < statusAt &&
    statusAt < urlAt && urlAt < noteAt,
    '单页顺序：标签 → 开关 → 域名下拉 → 域名状态提示 → 当前节点行 → 状态 → 订阅链接 → 用法说明');
  assert(!subBlock.includes('<select id="warpSubWarp"') && !subBlock.includes('id="warpSubWarp"') &&
    !subBlock.includes('前置 / 直连用的 WARP 身份'),
    '「前置 / 直连用的 WARP 身份」下拉选择框已移除');
  assert(subBlock.includes('<div class="hintline" id="warpSubWarpName">当前节点：读取中…</div>'),
    '改为只读的「当前节点」行 #warpSubWarpName');
  assert(!subBlock.includes('warpSubPanelAll') && !subBlock.includes('warpSubPanelList') &&
    !subBlock.includes('warpSubExitAll') && !subBlock.includes('warpSubExitList') &&
    !subBlock.includes('warpSubSkip') && !subBlock.includes('warpSubDirect') &&
    !subBlock.includes('warpSubPanelItem') && !subBlock.includes('warpSubExitItem') &&
    !subBlock.includes('包含内容') && !subBlock.includes('<h4>面板端点</h4>') &&
    !subBlock.includes('<h4>VPN Gate 出口</h4>'),
    '面板端点区与 VPN Gate 出口国家勾选区已完全移除');
  assert(!subBlock.includes('warpSubStep1') && !subBlock.includes('warpSubStep2') &&
    !subBlock.includes('id="warpSubNext"') && !subBlock.includes('id="warpSubBack"') &&
    !subBlock.includes('上一步') && !subBlock.includes('下一步'),
    '订阅小窗不再有分步向导与上一步/下一步按钮');
  const adminJsWarp = fs.readFileSync('web/admin.js', 'utf8');
  assert(!adminJsWarp.includes('warpSubStep') && !adminJsWarp.includes('warpSubNext') &&
    !adminJsWarp.includes('warpSubBack'), '前端已移除分步向导逻辑');
  assert(!adminJsWarp.includes('warpSubPanelAll') && !adminJsWarp.includes('warpSubExitAll') &&
    !adminJsWarp.includes('warpSubSkip') && !adminJsWarp.includes('warpSubDirect') &&
    !adminJsWarp.includes('warpSubPanelItem') && !adminJsWarp.includes('warpSubExitItem') &&
    !adminJsWarp.includes('panel_mode') && !adminJsWarp.includes('exit_mode') &&
    !adminJsWarp.includes('exit_countries') && !adminJsWarp.includes('panel_items'),
    '前端已移除面板节点/国家勾选逻辑');
  assert(adminJsWarp.includes('data-wsubtab') === false || adminJsWarp.includes('warpSubTabEndpoints'),
    '前端绑定 WARP端点 标签');
  assert(!adminJsWarp.includes("$('#warpSubWarp')") && !adminJsWarp.includes('id="warpSubWarp"'),
    '前端已移除 #warpSubWarp 下拉渲染与绑定');
  assert(adminJsWarp.includes('普通 WARP 身份只加入') && adminJsWarp.includes('ZeroTrust 身份只加入') &&
    adminJsWarp.includes('两种端点不混用') && adminJsWarp.includes('一般无需设置「前置代理」'),
    '前端 WARP端点 说明写明按身份只取对应两组端点、两种端点不混用、一般无需前置代理');
  assert(subBlock.includes('id="warpSubEnabled"') && !subBlock.includes('id="warpSubEnabled" checked') &&
    subBlock.includes('class="subcheck subenable"'), '订阅开关默认关闭并放在顶部醒目位置');
  assert(subBlock.includes('<textarea id="warpSubURL" readonly rows="2"') &&
    subBlock.includes('placeholder="开启订阅后自动生成链接"'),
    '订阅链接用可换行只读 textarea，带未开启占位提示');
  assert(subBlock.includes('id="warpSubReset"') && !subBlock.includes('id="warpSubReset" hidden') &&
    subBlock.includes('<button class="danger" id="warpSubDelete">删除订阅</button>') &&
    subBlock.includes('<button id="warpSubRefresh">刷新出口</button>') && subBlock.includes('id="warpSubSave"') &&
    subBlock.includes('data-close="warpsubbox">关闭<') && subBlock.includes('id="warpSubCopy"'),
    '底栏有 重置令牌 / 删除订阅 / 刷新出口 / 保存 / 关闭 / 复制订阅链接');
  assert(subBlock.indexOf('id="warpSubReset"') < subBlock.indexOf('id="warpSubDelete"') &&
    subBlock.indexOf('id="warpSubDelete"') < subBlock.indexOf('id="warpSubRefresh"') &&
    subBlock.indexOf('id="warpSubRefresh"') < subBlock.indexOf('id="warpSubSave"') &&
    subBlock.indexOf('id="warpSubSave"') < subBlock.indexOf('data-close="warpsubbox">关闭<') &&
    subBlock.indexOf('data-close="warpsubbox">关闭<') < subBlock.indexOf('id="warpSubCopy"'),
    '底栏按钮顺序：重置令牌 → 删除订阅 → 刷新出口 → 保存 → 关闭 → 复制订阅链接');
  assert(subBlock.includes('前置代理') && subBlock.includes('不设前置代理，出口是直连的'),
    'VPN Gate 用法说明写明前置代理链式一步');
  assert(warpCss.includes('#warpsubbox .wseg{') && warpCss.includes('#warpsubbox .wseg button{') &&
    warpCss.includes('#warpsubbox .wseg button.on{'), '顶部两个标签按钮为醒目分段样式');
  assert(warpCss.includes('#warpsubbox #warpSubURL{') && warpCss.includes('word-break:break-all;overflow-wrap:anywhere') &&
    warpCss.includes('#warpsubbox .subenable{') && warpCss.includes('#warpsubbox .subenable input{width:24px;height:24px}'),
    '单页订阅样式：链接完整换行、顶部开关加大好点');
  assert(warpCss.includes('#warpsubbox #warpSubNote{'), '用法说明样式紧凑换行');
  assert(warpCss.includes('#warpsubbox .sheet .foot>button{flex:1 1 calc(50% - 4px)'),
    '订阅小窗底栏多按钮手机窄屏两列换行不溢出');
  assert(warpCss.includes('#warpsubbox .sheet .foot>#warpSubDelete{color:#e58e8a;border-color:rgba(194,84,80,.35)}'),
    '删除订阅按钮为警示色（danger）');
  assert(warpCss.includes('#warpsubbox #warpSubDomainHint{') && warpCss.includes('#warpsubbox #warpSubDomainHint.bad{color:var(--bad)}'),
    '域名状态提示单行紧凑，无证书时用警示色');
  assert(!warpCss.includes('#warpSubPanelList') && !warpCss.includes('#warpSubExitList') && !warpCss.includes('#warpsubbox .subgrp'),
    '已移除面板节点/国家勾选区样式');

  // 运行态：打开即显示 VPN Gate 标签、顶部开关、域名下拉与已生成链接
  const subInfo = (domain, status, label, note) => ({domain, status, label, note});
  const subDomainInfo = (o) => o.attachStatus
    ? [subInfo('fanout.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
       subInfo('attach.example.com', o.attachStatus, o.attachLabel, o.attachStatus === 'nginx_ready' ? '已挂接 /sub-warp/，保存不改 Nginx' : '保存时挂接 /sub-warp/'),
       subInfo('nocert.example.com', 'no_cert', '无证书 · 不可用', '该域名没有证书')]
    : [subInfo('fanout.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
       subInfo('attach.example.com', 'nginx_attach', '已有 Nginx · 保存时挂接 /sub-warp/', '保存时挂接 /sub-warp/'),
       subInfo('nocert.example.com', 'no_cert', '无证书 · 不可用', '该域名没有证书')];
  const subUrlPayload = (o) => Object.assign({
    kind: 'vpngate', enabled: false, has_token: true, can_delete: true,
    domains: ['fanout.example.com', 'attach.example.com', 'nocert.example.com'],
    domain_info: subDomainInfo({}),
    domain: 'fanout.example.com',
    url: 'https://fanout.example.com/sub-warp/tok1234567890abcdef', warp_id: 'w1',
    warp_name: 'WARP', warp_zerotrust: false, has_warp: true,
    exits: 3, countries: 2, skipped: 0, fetched_at: '', last_error: '',
    sub_bytes: 1024, generated_at: '2026-12-22T09:00:00+08:00',
  }, o || {});
  const subEpPayload = (o) => subUrlPayload(Object.assign({
    kind: 'endpoints', enabled: true,
    url: 'https://fanout.example.com/sub-warp/epToken1234567890abcdef',
    endpoints: 67, official_endpoints: 42, pool_endpoints: 25, endpoint_groups: {official: 42, warp_ipv6: 24, warp_ipv4: 1, zt_ipv6: 0, zt_ipv4: 0},
    endpoint_pool: 'warp', endpoint_pool_label: '普通 WARP 端点', endpoint_zt: false,
    builtin: false, fetched_at: '2026-12-22T08:00:00+08:00', sub_bytes: 8192,
  }, o || {}));
  const subEpZtPayload = (o) => subEpPayload(Object.assign({
    warp_id: 'w3', warp_name: 'WARP-ZT', warp_zerotrust: true,
    endpoint_pool: 'zerotrust', endpoint_pool_label: 'ZeroTrust 端点', endpoint_zt: true,
    endpoints: 16, official_endpoints: 0, pool_endpoints: 16, endpoint_groups: {official: 0, warp_ipv6: 0, warp_ipv4: 0, zt_ipv6: 12, zt_ipv4: 4},
  }, o || {}));
  ctx.renderWarp(mkNodes().concat([baseW3]));
  responses['api/warp/vpngate-sub?kind=vpngate&warp_id=w1'] = subUrlPayload();
  responses['api/warp/vpngate-sub?kind=endpoints&warp_id=w1'] = subEpPayload();
  const realFetchSub = ctx.fetch;
  const fetchedSubUrls = [];
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  await ctx.openWarpSub('w1');
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=vpngate&warp_id=w1') &&
    el('#warpsubbox').classList.contains('open') && el('#warpSubEnabled').checked === false &&
    el('#warpSubURL').value === 'https://fanout.example.com/sub-warp/tok1234567890abcdef' &&
    el('#warpSubDomain').value === 'fanout.example.com' &&
    el('#warpSubWarpName').textContent === '当前节点：WARP（普通 WARP）',
    '打开单页小窗：按 kind=vpngate&warp_id=w1 拉状态，当前节点行显示节点与普通 WARP 类型');
  assert(el('#warpSubTabVPNGate').classList.contains('on') && !el('#warpSubTabEndpoints').classList.contains('on') &&
    el('#warpSubRefresh').textContent === '刷新出口' && el('#warpSubNote').textContent.includes('前置代理'),
    '默认 VPN Gate 标签高亮、刷新按钮写刷新出口、说明为前置代理链式');
  assert(el('#warpSubDomain').innerHTML.includes('fanout.example.com（面板域名 · 免改）') &&
    el('#warpSubDomain').innerHTML.includes('attach.example.com（已有 Nginx · 保存时挂接 /sub-warp/）') &&
    el('#warpSubDomain').innerHTML.includes('nocert.example.com（无证书 · 不可用）'),
    '域名下拉每项带智能状态标签');
  assert(el('#warpSubDomainHint').hidden === false &&
    el('#warpSubDomainHint').textContent === '面板域名不改 Nginx' &&
    !el('#warpSubDomainHint').className.includes('bad'), '选中域名下方单行提示保存时的行为');
  // 下拉切换：提示实时更新；无证书域名显示警示样式
  el('#warpSubDomain').value = 'attach.example.com';
  el('#warpSubDomain').onchange({target: el('#warpSubDomain')});
  assert(el('#warpSubDomainHint').textContent === '保存时挂接 /sub-warp/未保存：点「保存」后订阅链接才换到这个域名。' &&
    !el('#warpSubDomainHint').className.includes('bad'), '切换到未保存的已有 Nginx 域名时提示实时更新并注明未保存');
  el('#warpSubDomain').value = 'nocert.example.com';
  el('#warpSubDomain').onchange({target: el('#warpSubDomain')});
  assert(el('#warpSubDomainHint').textContent === '该域名没有证书未保存：点「保存」后订阅链接才换到这个域名。' &&
    el('#warpSubDomainHint').className.includes('bad'), '无证书域名显示警示提示并注明未保存');
  el('#warpSubDomain').value = 'fanout.example.com';
  el('#warpSubDomain').onchange({target: el('#warpSubDomain')});
  assert(el('#warpSubStatus').textContent.includes('订阅已关闭：链接请求会被拒绝，重新开启后恢复原链接'),
    '关闭但已有令牌时状态行提示关闭并会恢复原链接');
  // 从未开启（无令牌）：URL 为空带占位，复制/重置/删除禁用，开关仍可用
  responses['api/warp/vpngate-sub?kind=vpngate&warp_id=w1'] =
    subUrlPayload({ enabled: false, has_token: false, can_delete: false, url: '' });
  await ctx.openWarpSub('w1');
  assert(el('#warpSubURL').value === '' && el('#warpSubURL').placeholder === '开启订阅后自动生成链接' &&
    el('#warpSubCopy').disabled === true && el('#warpSubReset').disabled === true &&
    el('#warpSubDelete').disabled === true && el('#warpSubEnabled').disabled === false &&
    el('#warpSubStatus').textContent.includes('未开启：勾选「开启订阅」后生成链接'),
    '无令牌时链接为空带占位提示，复制/重置/删除禁用，开关可用，状态提示开启后生成链接');
  // 打开开关 ON：先选域名再勾开启，提交 kind+enabled+warp_id+所选 domain，
  // 链接直接用所选域名生成（回归：曾漏传 domain 丢弃选择、回落面板域名）
  const toggleOnSent = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { toggleOnSent[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/config'] = subUrlPayload({
    enabled: true, domain: 'attach.example.com',
    url: 'https://attach.example.com/sub-warp/tok1234567890abcdef',
  });
  el('#warpSubDomain').value = 'attach.example.com';
  await el('#warpSubEnabled').onchange({ target: { checked: true } });
  ctx.fetch = realFetchSub;
  const toggleOnBody = toggleOnSent['api/warp/vpngate-sub/config'];
  assert(toggleOnBody && toggleOnBody.kind === 'vpngate' && toggleOnBody.enabled === true &&
    toggleOnBody.warp_id === 'w1' && toggleOnBody.domain === 'attach.example.com' &&
    el('#warpSubEnabled').checked === true &&
    el('#warpSubDomain').value === 'attach.example.com' &&
    el('#warpSubURL').value === 'https://attach.example.com/sub-warp/tok1234567890abcdef' &&
    el('#toast').textContent === '订阅已开启' && el('#warpSubCopy').disabled === false &&
    el('#warpSubReset').disabled === false,
    '选域名后开启订阅提交 kind+enabled+warp_id+domain，链接用所选域名并启用复制/重置');
  responses['api/warp/vpngate-sub?kind=vpngate&warp_id=w1'] = subUrlPayload({ enabled: true });
  await ctx.openWarpSub('w1');
  assert(el('#warpSubEnabled').checked === true, '已开启订阅时开关回显勾选');
  assert(el('#warpSubStatus').textContent.includes('出口 3 条') &&
    el('#warpSubStatus').textContent.includes('2 个国家/地区'), '开启订阅后状态行显示出口统计');
  // 修改域名下拉后点「保存」：POST 带上 kind=vpngate、新域名与 WARP 身份并立即回显新链接
  const sentWarpSub = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentWarpSub[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/config'] = subUrlPayload({
    enabled: true, domain: 'sub.example.com',
    url: 'https://sub.example.com/sub-warp/tok1234567890abcdef',
  });
  el('#warpSubDomain').value = 'sub.example.com';
  await el('#warpSubSave').onclick();
  ctx.fetch = realFetchSub;
  const savedV = sentWarpSub['api/warp/vpngate-sub/config'];
  assert(savedV && savedV.kind === 'vpngate' && savedV.domain === 'sub.example.com' && savedV.warp_id === 'w1' &&
    !('panel_mode' in savedV) && !('panel_keys' in savedV) && !('exit_mode' in savedV) && !('exit_countries' in savedV),
    'VPN Gate 点「保存」带 kind=vpngate 与域名/WARP 身份，不再提交面板节点/国家选项');
  assert(el('#warpSubURL').value === 'https://sub.example.com/sub-warp/tok1234567890abcdef' &&
    el('#toast').textContent === '订阅设置已保存', '保存后立即显示新域名订阅链接并提示已保存');
  // 保存触发 Nginx 挂接：toast 带 nginx_message，标签立即翻成已挂接
  responses['api/warp/vpngate-sub/config'] = subUrlPayload({
    enabled: true, domain: 'attach.example.com',
    domain_info: subDomainInfo({attachStatus: 'nginx_ready', attachLabel: '已有 Nginx · 已挂接 /sub-warp/'}),
    nginx_action: 'attached', nginx_message: '已挂接 /sub-warp/ 到现有 Nginx',
    url: 'https://attach.example.com/sub-warp/tok1234567890abcdef',
  });
  el('#warpSubDomain').value = 'attach.example.com';
  await el('#warpSubSave').onclick();
  assert(el('#toast').textContent === '订阅设置已保存 · 已挂接 /sub-warp/ 到现有 Nginx',
    '保存后 toast 反映 nginx_message');
  assert(el('#warpSubDomain').innerHTML.includes('attach.example.com（已有 Nginx · 已挂接 /sub-warp/）'),
    '保存后 domain_info 重新渲染，标签翻成已挂接 /sub-warp/');
  assert(el('#warpSubDomainHint').textContent === '已挂接 /sub-warp/，保存不改 Nginx',
    '保存后选中域名的提示同步更新');
  // 顶部开关单独切换提交 kind+enabled+warp_id+当前域名，关闭后仍保留链接
  const toggleSent = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { toggleSent[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/config'] = subUrlPayload({
    enabled: false, domain: 'sub.example.com',
    url: 'https://sub.example.com/sub-warp/tok1234567890abcdef',
  });
  await el('#warpSubEnabled').onchange({ target: { checked: false } });
  ctx.fetch = realFetchSub;
  const toggleBody = toggleSent['api/warp/vpngate-sub/config'];
  assert(toggleBody && Object.keys(toggleBody).length === 4 && toggleBody.kind === 'vpngate' &&
    toggleBody.enabled === false && toggleBody.warp_id === 'w1' &&
    toggleBody.domain === 'attach.example.com' &&
    el('#warpSubEnabled').checked === false && el('#toast').textContent === '订阅已关闭' &&
    el('#warpSubURL').value === 'https://sub.example.com/sub-warp/tok1234567890abcdef',
    '顶部开关单独切换提交 kind+enabled+warp_id+当前域名，关闭后仍保留链接');
  // VPN Gate 标签重置令牌也带 kind=vpngate
  const vResetSent = {};
  const prevConfirmV = ctx.confirmBox;
  ctx.confirmBox = async () => true;
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { vResetSent[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/reset-token'] = subUrlPayload({
    enabled: false, domain: 'sub.example.com',
    url: 'https://sub.example.com/sub-warp/newVToken1234567890abcdef',
  });
  await el('#warpSubReset').onclick();
  ctx.confirmBox = prevConfirmV;
  ctx.fetch = realFetchSub;
  assert(vResetSent['api/warp/vpngate-sub/reset-token'] &&
    vResetSent['api/warp/vpngate-sub/reset-token'].kind === 'vpngate' &&
    vResetSent['api/warp/vpngate-sub/reset-token'].warp_id === 'w1' &&
    el('#toast').textContent === '令牌已重置', 'VPN Gate 重置令牌提交 kind=vpngate 与 warp_id=w1');

  // ---- 切到 WARP端点 标签：拉 ?kind=endpoints&warp_id=w1，文案/状态/链接/按钮全部切换 ----
  fetchedSubUrls.length = 0;
  responses['api/warp/vpngate-sub?kind=endpoints&warp_id=w1'] = subEpPayload({
    enabled: true, domain: 'ep.example.com',
    domains: ['fanout.example.com', 'ep.example.com'],
    domain_info: [
      subInfo('fanout.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
      subInfo('ep.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
    ],
    url: 'https://ep.example.com/sub-warp/epToken1234567890abcdef',
  });
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  await el('#warpSubTabEndpoints').onclick();
  ctx.fetch = realFetchSub;
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=endpoints&warp_id=w1'),
    '切到 WARP端点 标签按 kind=endpoints 且继续带同一个 warp_id=w1 拉状态');
  assert(el('#warpSubTabEndpoints').classList.contains('on') && !el('#warpSubTabVPNGate').classList.contains('on'),
    '标签高亮切到 WARP端点');
  assert(el('#warpSubWarpName').textContent === '当前节点：WARP（普通 WARP）',
    '切标签后当前节点行仍显示进入的节点');
  assert(el('#warpSubRefresh').textContent === '刷新端点', '刷新按钮文案随标签变成刷新端点');
  assert(el('#warpSubNote').textContent.includes('当前 WARP 身份对应的端点池') &&
    el('#warpSubNote').textContent.includes('普通 WARP 身份只加入') &&
    el('#warpSubNote').textContent.includes('ZeroTrust 身份只加入') &&
    el('#warpSubNote').textContent.includes('两种端点不混用') &&
    el('#warpSubNote').textContent.includes('一般无需设置「前置代理」'),
    'WARP端点 用法说明写明按身份只取对应两组端点、两种端点不混用、一般无需前置代理');
  assert(el('#warpSubStatus').textContent.includes('普通 WARP 端点 67 条（官方入口 42 + 端点池 25，IPv6 + IPv4，已去重）') &&
    el('#warpSubStatus').textContent.includes('上次更新'),
    'WARP端点 状态显示普通 WARP 端点池与去重后条数、上次更新');
  assert(el('#warpSubEnabled').checked === true &&
    el('#warpSubDomain').value === 'ep.example.com' &&
    el('#warpSubURL').value === 'https://ep.example.com/sub-warp/epToken1234567890abcdef',
    '切标签后回显该组开关、域名与订阅链接');
  // 内建快照时状态提示内置快照
  responses['api/warp/vpngate-sub?kind=endpoints&warp_id=w1'] = subEpPayload({enabled: true, fetched_at: '', builtin: true});
  await ctx.openWarpSub();
  assert(el('#warpSubStatus').textContent.includes('当前为内置快照'),
    'WARP端点 内置快照时状态提示可点刷新端点');
  responses['api/warp/vpngate-sub?kind=endpoints&warp_id=w1'] = subEpPayload({
    enabled: true, domain: 'ep.example.com',
    domains: ['fanout.example.com', 'ep.example.com'],
    domain_info: [
      subInfo('fanout.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
      subInfo('ep.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
    ],
    url: 'https://ep.example.com/sub-warp/epToken1234567890abcdef',
  });
  await ctx.openWarpSub();
  // WARP端点 保存带 kind=endpoints
  const sentEpSave = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentEpSave[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/config'] = subEpPayload({
    enabled: true, domain: 'ep2.example.com',
    url: 'https://ep2.example.com/sub-warp/epToken1234567890abcdef',
  });
  el('#warpSubDomain').value = 'ep2.example.com';
  await el('#warpSubSave').onclick();
  ctx.fetch = realFetchSub;
  const savedE = sentEpSave['api/warp/vpngate-sub/config'];
  assert(savedE && savedE.kind === 'endpoints' && savedE.domain === 'ep2.example.com' &&
    savedE.warp_id === 'w1' && !('panel_mode' in savedE) && !('exit_mode' in savedE),
    'WARP端点 点「保存」带 kind=endpoints、域名与进入节点的 warp_id');
  assert(el('#warpSubURL').value === 'https://ep2.example.com/sub-warp/epToken1234567890abcdef',
    'WARP端点 保存后立即回显新域名订阅链接');
  // WARP端点 同样：改选域名后勾开启，请求带 kind=endpoints 与所选 domain，
  // 链接直接换到所选域名（与 VPN Gate 共用同一勾选处理函数）
  const sentEpToggle = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentEpToggle[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/config'] = subEpPayload({
    enabled: true, domain: 'fanout.example.com',
    url: 'https://fanout.example.com/sub-warp/epToken1234567890abcdef',
    nginx_message: '已挂接 /sub-warp/ 到现有 Nginx',
  });
  el('#warpSubDomain').value = 'fanout.example.com';
  el('#warpSubDomain').onchange({target: el('#warpSubDomain')});
  assert(el('#warpSubDomainHint').textContent.includes('未保存：点「保存」后订阅链接才换到这个域名。'),
    'WARP端点 改选未保存域名时提示注明未保存');
  await el('#warpSubEnabled').onchange({ target: { checked: true } });
  ctx.fetch = realFetchSub;
  const epToggleBody = sentEpToggle['api/warp/vpngate-sub/config'];
  assert(epToggleBody && epToggleBody.kind === 'endpoints' && epToggleBody.enabled === true &&
    epToggleBody.warp_id === 'w1' && epToggleBody.domain === 'fanout.example.com' &&
    el('#warpSubDomain').value === 'fanout.example.com' &&
    el('#warpSubURL').value === 'https://fanout.example.com/sub-warp/epToken1234567890abcdef' &&
    el('#toast').textContent === '订阅已开启 · 已挂接 /sub-warp/ 到现有 Nginx',
    'WARP端点 选域名后开启提交 kind=endpoints+enabled+warp_id+domain，链接用所选域名且 toast 带 nginx_message');
  // ---- 从 ZeroTrust 节点进入：点管理弹窗「订阅链接」捕获节点 id，GET ?warp_id=w3 只读预览 ZeroTrust 池 ----
  const epDomainsW3 = {
    enabled: true, domain: 'ep.example.com',
    domains: ['fanout.example.com', 'ep.example.com'],
    domain_info: [
      subInfo('fanout.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
      subInfo('ep.example.com', 'panel', '面板域名 · 免改', '面板域名不改 Nginx'),
    ],
    url: 'https://ep.example.com/sub-warp/ztToken1234567890abcdef',
  };
  fetchedSubUrls.length = 0;
  responses['api/warp/vpngate-sub?kind=vpngate&warp_id=w3'] = subUrlPayload({
    enabled: true, warp_id: 'w3', warp_name: 'WARP-ZT', warp_zerotrust: true,
    domain: 'ep.example.com', domains: ['fanout.example.com', 'ep.example.com'],
    url: 'https://ep.example.com/sub-warp/ztToken1234567890abcdef',
  });
  responses['api/warp/vpngate-sub?kind=endpoints&warp_id=w3'] = subEpZtPayload(epDomainsW3);
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  ctx.openWarpManage('w3');
  const fakeSubBtn = {dataset: {wmact: 'sub'}, textContent: '订阅链接', disabled: false};
  for(const [t, fn] of docListeners) if(t === 'click')
    await fn({target: {closest: sel => sel === '[data-wmact]' ? fakeSubBtn : null}});
  ctx.fetch = realFetchSub;
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=vpngate&warp_id=w3') &&
    el('#warpsubbox').classList.contains('open') &&
    el('#warpSubWarpName').textContent === '当前节点：WARP-ZT（ZeroTrust）',
    '从管理弹窗点「订阅链接」进入：捕获该节点 id，GET 带 warp_id=w3，当前节点行显示 ZeroTrust 类型');
  fetchedSubUrls.length = 0;
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  await el('#warpSubTabEndpoints').onclick();
  ctx.fetch = realFetchSub;
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=endpoints&warp_id=w3') &&
    el('#warpSubWarpName').textContent === '当前节点：WARP-ZT（ZeroTrust）' &&
    el('#warpSubStatus').textContent.includes('ZeroTrust 端点 16 条（端点池 16，IPv6 + IPv4，已去重）'),
    '切到 WARP端点 继续用进入节点的 warp_id=w3，端点池统计切到 ZeroTrust 16 条');
  fetchedSubUrls.length = 0;
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  await el('#warpSubTabVPNGate').onclick();
  ctx.fetch = realFetchSub;
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=vpngate&warp_id=w3') &&
    el('#warpSubWarpName').textContent === '当前节点：WARP-ZT（ZeroTrust）',
    '切回 VPN Gate 标签仍带同一个 warp_id=w3，不换节点');
  fetchedSubUrls.length = 0;
  ctx.fetch = async (url, opts) => {
    fetchedSubUrls.push(url);
    return realFetchSub(url, opts);
  };
  await el('#warpSubTabEndpoints').onclick();
  ctx.fetch = realFetchSub;
  assert(fetchedSubUrls.includes('api/warp/vpngate-sub?kind=endpoints&warp_id=w3'),
    '再次切回 WARP端点 仍带 warp_id=w3');
  // WARP端点 刷新端点带 kind=endpoints 与进入节点的 warp_id
  const sentEpRefresh = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentEpRefresh[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/refresh'] = subEpZtPayload({enabled: true, endpoints: 16});
  await el('#warpSubRefresh').onclick();
  ctx.fetch = realFetchSub;
  assert(sentEpRefresh['api/warp/vpngate-sub/refresh'] &&
    sentEpRefresh['api/warp/vpngate-sub/refresh'].kind === 'endpoints' &&
    sentEpRefresh['api/warp/vpngate-sub/refresh'].warp_id === 'w3' &&
    el('#toast').textContent === '端点已刷新：16 条',
    'WARP端点 点「刷新端点」提交 kind=endpoints + warp_id=w3 并提示刷新端点数');
  // WARP端点 重置令牌带 kind=endpoints 与进入节点的 warp_id
  const epResetSent = {};
  const prevConfirmE = ctx.confirmBox;
  ctx.confirmBox = async () => true;
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { epResetSent[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  responses['api/warp/vpngate-sub/reset-token'] = subEpZtPayload({
    enabled: true, url: 'https://ep.example.com/sub-warp/newEpToken1234567890abcdef',
  });
  await el('#warpSubReset').onclick();
  ctx.confirmBox = prevConfirmE;
  ctx.fetch = realFetchSub;
  assert(epResetSent['api/warp/vpngate-sub/reset-token'] &&
    epResetSent['api/warp/vpngate-sub/reset-token'].kind === 'endpoints' &&
    epResetSent['api/warp/vpngate-sub/reset-token'].warp_id === 'w3' &&
    el('#toast').textContent === '令牌已重置', 'WARP端点 重置令牌提交 kind=endpoints 与 warp_id=w3');
  // WARP端点 删除：先 confirmBox；取消不发请求；确认后带 kind=endpoints 并关闭弹窗
  const sentDelete = {};
  ctx.fetch = async (url, opts) => {
    if (opts && opts.body) { try { sentDelete[url] = JSON.parse(opts.body); } catch (e) {} }
    return realFetchSub(url, opts);
  };
  const prevConfirm = ctx.confirmBox;
  const delAsks = [];
  let delAnswer = false;
  ctx.confirmBox = async (text, compact) => { delAsks.push({text, compact}); return delAnswer; };
  await el('#warpSubDelete').onclick();
  assert(delAsks.length === 1 && delAsks[0].text.includes('删除当前「WARP端点」订阅') &&
    delAsks[0].text.includes('/sub-warp/') &&
    !sentDelete['api/warp/vpngate-sub/delete'] && el('#warpsubbox').classList.contains('open'),
    'WARP端点 删除先弹 confirmBox（说明只重置本组令牌与 Nginx 保留条件），点取消不调接口、弹窗不关');
  responses['api/warp/vpngate-sub/delete'] = subEpZtPayload({
    enabled: false, has_token: false, can_delete: false, url: '',
    domain: 'fanout.example.com', warp_name: 'WARP-ZT', warp_zerotrust: true,
    nginx_message: '另一组订阅仍在使用域名 ep.example.com，已保留 Nginx /sub-warp/ 配置',
    nginx_kept: true,
  });
  delAnswer = true;
  await el('#warpSubDelete').onclick();
  ctx.confirmBox = prevConfirm;
  ctx.fetch = realFetchSub;
  assert(delAsks.length === 2 && sentDelete['api/warp/vpngate-sub/delete'] &&
    sentDelete['api/warp/vpngate-sub/delete'].kind === 'endpoints',
    'WARP端点 确认后 POST /api/warp/vpngate-sub/delete 带 kind=endpoints');
  assert(el('#warpSubEnabled').checked === false && el('#warpSubURL').value === '' &&
    el('#warpSubCopy').disabled === true && el('#warpSubReset').disabled === true &&
    el('#warpSubDelete').disabled === true,
    '删除后界面重渲染为该组干净默认状态（无令牌、空链接、复制/重置/删除禁用）');
  assert(!el('#warpsubbox').classList.contains('open') &&
    el('#toast').textContent === '已删除订阅 · 另一组订阅仍在使用域名 ep.example.com，已保留 Nginx /sub-warp/ 配置',
    '删除成功关闭弹窗并带 nginx_message 提示保留配置');
  ctx.closeModal('warpsubbox');
  ctx.renderWarp(mkNodes());
  ctx.closeModal('warpsubbox');

  const clickWact = async (wid, act) => {
    const card = {dataset: {warp: wid}};
    const fakeBtn = {dataset: {wact: act}, textContent: act, closest: sel => sel === '[data-warp]' ? card : null};
    for(const [t, fn] of docListeners) if(t === 'click')
      await fn({target: {closest: sel => sel === '[data-wact]' ? fakeBtn : null}});
  };
  const clickWm = async (act, extra) => {
    const fakeBtn = {dataset: Object.assign({wmact: act}, extra || {}), textContent: act, disabled: false};
    for(const [t, fn] of docListeners) if(t === 'click')
      await fn({target: {closest: sel => sel === '[data-wmact]' ? fakeBtn : null}});
  };
  const clickWendpoint = async (ep) => {
    const fakeBtn = {dataset: {wendpoint: ep}, textContent: ep, disabled: false, closest: () => null};
    for(const [t, fn] of docListeners) if(t === 'click')
      await fn({target: {closest: sel => sel === '[data-wendpoint]' ? fakeBtn : null}});
  };

  // 卡片复制链接 + 弹窗导出（Throne / JSON / 链接）
  const copied = [];
  const realCopy = ctx.copy;
  ctx.copy = (t, l) => { copied.push([t, l]); };
  await clickWact('w2', 'link');
  await clickWact('w2', 'manage');
  await new Promise(r => setTimeout(r, 0));
  await new Promise(r => setTimeout(r, 0));
  assert(el('#warpmanage').classList.contains('open'), '点 WARP 卡片「管理」打开 #warpmanage 弹窗');
  assert(el('#wmName').textContent === 'WARP-MASQUE' && el('#wmTags').innerHTML.includes('MASQUE') &&
    el('#wmTags').innerHTML.includes('WARP+'), '管理弹窗显示名称与类型/套餐标签');
  assert(el('#wmLink').textContent === baseW2.link, '管理弹窗显示分享链接预览框');
  assert(el('#wmEndpoint').value === '162.159.198.2:443' && el('#wmSub').textContent.includes('162.159.198.2:443'),
    '管理弹窗 Endpoint 回显当前端点');
  assert(el('#wmThroneBtn').hidden === false && el('#wmJSONBtn').hidden === false, 'MASQUE 有 Throne / JSON 导出按钮');
  assert(el('#wmTransportWrap').hidden === false && el('#wmTransportWrap').innerHTML.includes('data-wtransport="auto"') &&
    el('#wmTransportWrap').innerHTML.includes('class="on"') && el('#wmTransportWrap').innerHTML.includes('H3') &&
    el('#wmTransportWrap').innerHTML.includes('H2'), 'MASQUE 管理弹窗有传输三档且当前档高亮');
  assert(el('#wmPresets').hidden === false && el('#wmPresets').innerHTML.includes('162.159.198.2:8443') &&
    el('#wmPresets').innerHTML.includes('data-wendpoint="162.159.198.2:443"'), 'MASQUE 管理弹窗保留端点预设');
  const wmPresetsHTML = el('#wmPresets').innerHTML;
  assert(wmPresetsHTML.includes('地区出口（第三方端点）'), 'MASQUE 预设区有地区出口分组');
  for(const t of ['WARP IPv6（NAT64）（24）', 'WARP IPv4（中继）（1）',
      'ZeroTrust IPv6（需 ZeroTrust 身份，面板身份用不了）（12）',
      'ZeroTrust IPv4（需 ZeroTrust 身份，面板身份用不了）（4）'])
    assert(wmPresetsHTML.includes(t), '第三方端点分组：' + t);
  assert(wmPresetsHTML.includes('>美国<') && wmPresetsHTML.includes('>芬兰<') &&
    wmPresetsHTML.includes('>大马<') && wmPresetsHTML.includes('>新加坡<') &&
    !wmPresetsHTML.includes('>美国1<') && !wmPresetsHTML.includes('>美国8<') &&
    !wmPresetsHTML.includes('>芬兰6<') && !wmPresetsHTML.includes('>新加坡1<'),
    '每国一个按钮、无编号按钮');
  assert(wmPresetsHTML.includes('data-wmact="epcountry" data-epgroup="warp_ipv6" data-epcountry="美国"') &&
    wmPresetsHTML.includes('title="8 条，点击选择具体 IP"') &&
    !wmPresetsHTML.includes('data-wendpoint="[2602:fc59:b0:64::a29f:c602]:443"'),
    '国家按钮带组/国家数据，具体 IP 不直接铺在预设区');
  assert((wmPresetsHTML.match(/disabled/g) || []).length === 3 &&
    !wmPresetsHTML.includes('data-epgroup="zt_ipv6"') &&
    !wmPresetsHTML.includes('data-epgroup="zt_ipv4"'),
    'ZeroTrust 两组国家按钮禁用且不可点选（不弹窗）');
  assert(wmBlock.includes('id="warpepcountry"') && wmBlock.includes('id="wepcList"') &&
    wmBlock.includes('data-close="warpepcountry"'), '有国家端点小窗弹窗');
  assert(wmPresetsHTML.includes('data-wmact="epupdate"') && wmPresetsHTML.includes('更新端点') &&
    wmPresetsHTML.includes('内置快照') && wmPresetsHTML.includes('共 41 条'),
    '端点更新按钮与快照状态显示');
  assert(wmPresetsHTML.includes('第三方网关/中继转发') && wmPresetsHTML.includes('不经你的服务器') &&
    wmPresetsHTML.includes('真实 IP') && wmPresetsHTML.includes('IPv6') &&
    wmPresetsHTML.includes('出口国家大致对应、不保证') &&
    wmPresetsHTML.includes('面板服务器会访问 nat64.net') && wmPresetsHTML.includes('masque.pages.dev') &&
    wmPresetsHTML.includes('masque 41 · nat64.net 33'), '地区预设带第三方风险与双源更新来源提示');
  assert(warpCss.includes('#warpmanage .wmregion{flex:1 1 100%') &&
    warpCss.includes('#warpmanage .wmepgroups{max-height:220px;overflow-y:auto'),
    '地区预设分组整行排布与滚动区样式（窄屏不溢出）');
  // 点国家按钮弹小窗列具体 IP，点选应用并关小窗，当前条与国家按钮高亮
  await clickWm('epcountry', {epgroup: 'warp_ipv6', epcountry: '美国'});
  assert(el('#warpepcountry').classList.contains('open'), '点美国按钮打开国家端点小窗');
  assert(el('#wepcTitle').textContent === '美国端点（8 条）', '小窗标题显示国家与条数');
  assert((el('#wepcList').innerHTML.match(/data-wendpoint=/g) || []).length === 8 &&
    el('#wepcList').innerHTML.includes('>[2602:fc59:b0:64::a29f:c602]:443</button>'),
    '小窗逐条列完整 IP');
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({}, {endpoint: '[2602:fc59:b0:64::a29f:c602]:443'})};
  await clickWendpoint('[2602:fc59:b0:64::a29f:c602]:443');
  assert(!el('#warpepcountry').classList.contains('open'), '点选具体 IP 后关小窗');
  assert(el('#wmEndpoint').value === '[2602:fc59:b0:64::a29f:c602]:443', '点选后 endpoint 输入框同步');
  assert(/data-epcountry="美国"[^>]*class="on"/.test(el('#wmPresets').innerHTML),
    '当前 endpoint 所属国家按钮高亮');
  await clickWm('epcountry', {epgroup: 'warp_ipv6', epcountry: '美国'});
  assert(el('#wepcList').innerHTML.includes('data-wendpoint="[2602:fc59:b0:64::a29f:c602]:443" class="on"'),
    '小窗当前选中条高亮');
  ctx.closeModal('warpepcountry');
  // 手动更新端点
  await clickWm('epupdate');
  await new Promise(r => setTimeout(r, 0));
  assert(el('#wmPresets').innerHTML.includes('更新于') &&
    el('#wmPresets').innerHTML.includes('共 41 条'), '点更新端点后显示更新时间');
  assert(el('#wmProbe').hidden === true && el('#wmProbeList').innerHTML === '', '管理弹窗初始不展开测速区');
  for(const act of ['throne', 'json', 'link']) await clickWm(act);
  ctx.copy = realCopy;
  assert(copied.length === 4 && copied[0][0].startsWith('masque://') && copied[0][1] === '已复制链接' &&
    copied[1][0].startsWith('throne://') && copied[1][1] === '已复制 Throne 链接' &&
    copied[2][0].includes('masque-client') && copied[2][1] === '已复制 JSON' &&
    copied[3][0].startsWith('masque://') && copied[3][1] === '已复制链接',
    'WARP 卡片/弹窗复制链接、Throne、JSON 内容与提示对 ' + JSON.stringify(copied));

  // WireGuard 管理弹窗：不显示 Throne/传输/预设
  await clickWact('w1', 'manage');
  assert(el('#wmName').textContent === 'WARP' && el('#wmTags').innerHTML.includes('WireGuard') &&
    el('#wmTags').innerHTML.includes('免费版'), '切换管理 WireGuard 节点');
  assert(el('#wmThroneBtn').hidden === true && el('#wmJSONBtn').hidden === false, 'WireGuard 无 Throne 按钮，保留 JSON');
  assert(el('#wmTransportWrap').hidden === true && el('#wmPresets').hidden === true, 'WireGuard 不显示 MASQUE 传输与预设');
  assert(el('#wmEndpoint').value === '162.159.192.6:2408', 'WireGuard endpoint 回显');

  const sent = {};
  const realFetchW = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ sent[url] = JSON.parse(opts.body); }catch(e){} }
    return realFetchW(url, opts);
  };
  // 手改 endpoint + 保存
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({endpoint: '162.159.192.8:2408'}, {})};
  el('#wmEndpoint').value = '162.159.192.8:2408';
  await clickWm('epsave');
  assert(sent['api/warp/endpoint'] && sent['api/warp/endpoint'].id === 'w1' &&
    sent['api/warp/endpoint'].endpoint === '162.159.192.8:2408', '管理弹窗保存 endpoint 调用 /api/warp/endpoint');
  assert(el('#toast').textContent === 'endpoint 已改' && el('#wmEndpoint').value === '162.159.192.8:2408',
    '保存成功提示 endpoint 已改并更新输入框');
  assert(el('#warpnodes').innerHTML.includes('162.159.192.8:2408') && el('#warpmanage').classList.contains('open'),
    '保存后背景列表卡片同步更新且弹窗保持打开');

  // 优选测速：弹窗内展开、右上角「收起」立即隐藏并清空
  responses['api/warp/probe'] = {ok: true,
    results: [{endpoint: '162.159.192.1:2408', ms: 12}, {endpoint: '162.159.192.2:2408', ms: 25}],
    stats: {tried: 3, answered: 2}, candidates: []};
  await clickWm('probe');
  assert(sent['api/warp/probe'] && sent['api/warp/probe'].id === 'w1', '优选测速调用 /api/warp/probe');
  assert(el('#wmProbe').hidden === false && el('#wmProbeHint').textContent.includes('服务器侧测速') &&
    el('#wmProbeHint').textContent.includes('2/3'), '测速结果在管理弹窗内展开并显示统计');
  assert(el('#wmProbeList').innerHTML.includes('data-wendpoint="162.159.192.1:2408"') &&
    el('#wmProbeList').innerHTML.includes('12ms'), '测速列表列出候选 endpoint 与耗时');
  await clickWm('probeclose');
  assert(el('#wmProbe').hidden === true && el('#wmProbeList').innerHTML === '' && el('#wmProbeHint').textContent === '',
    '点「收起」立即隐藏并清空测速列表');

  // 点选测速结果：直接切换并同步输入框、测速区与背景卡片
  await clickWm('probe');
  assert(el('#wmProbe').hidden === false, '再次优选测速展开');
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({endpoint: '162.159.192.1:2408'}, {})};
  delete sent['api/warp/endpoint'];
  await clickWendpoint('162.159.192.1:2408');
  assert(sent['api/warp/endpoint'] && sent['api/warp/endpoint'].id === 'w1' &&
    sent['api/warp/endpoint'].endpoint === '162.159.192.1:2408', '点选测速结果直接调用 /api/warp/endpoint 切换');
  assert(el('#toast').textContent === 'endpoint 已换', '点选测速结果 toast：endpoint 已换');
  assert(el('#wmEndpoint').value === '162.159.192.1:2408' && el('#warpnodes').innerHTML.includes('162.159.192.1:2408'),
    '点选后同步更新弹窗输入框与背景列表卡片');
  assert(el('#wmProbeList').innerHTML.includes('data-wendpoint="162.159.192.1:2408" class="on"'),
    '点选后测速区标出当前已选 endpoint');

  // MASQUE 传输三档在管理弹窗内切换
  ctx.renderWarp(mkNodes());
  await clickWact('w2', 'manage');
  responses['api/warp/transport'] = {ok: true, nodes: mkNodes({}, {transport: 'h3'})};
  await clickWm('transport', {wtransport: 'h3'});
  assert(sent['api/warp/transport'] && sent['api/warp/transport'].id === 'w2' &&
    sent['api/warp/transport'].transport === 'h3', 'MASQUE 管理弹窗切换传输调用 /api/warp/transport');
  assert(el('#toast').textContent === '传输已改：只走 H3', '切换传输 toast 正确');
  assert(el('#wmTransportWrap').innerHTML.includes('data-wtransport="h3" class="on"'), '切换后传输档高亮更新');

  // MASQUE 同样支持优选测速（后端 warpProbeMasqueEndpoints）：弹窗内同一按钮可用
  responses['api/warp/probe'] = {ok: true,
    results: [{endpoint: '162.159.198.2:8443', ms: 18}], stats: {tried: 4, answered: 1}, candidates: []};
  delete sent['api/warp/probe'];
  await clickWm('probe');
  assert(sent['api/warp/probe'] && sent['api/warp/probe'].id === 'w2', 'MASQUE 管理弹窗优选测速调用 /api/warp/probe');
  assert(el('#wmProbe').hidden === false && el('#wmProbeList').innerHTML.includes('162.159.198.2:8443') &&
    el('#wmProbeList').innerHTML.includes('18ms'), 'MASQUE 优选测速结果同样在弹窗内展开');
  // 点选 MASQUE 测速/预设里的 endpoint 同样走 data-wendpoint 切换
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({}, {endpoint: '162.159.198.2:8443'})};
  delete sent['api/warp/endpoint'];
  await clickWendpoint('162.159.198.2:8443');
  assert(sent['api/warp/endpoint'] && sent['api/warp/endpoint'].id === 'w2' &&
    sent['api/warp/endpoint'].endpoint === '162.159.198.2:8443' && el('#toast').textContent === 'endpoint 已换',
    'MASQUE 点选预设/测速 endpoint 同样直接切换');
  await clickWm('probeclose');
  // 点选地区预设（美国 NAT64）：同样直接应用，输入框同步、按钮高亮
  const usEP = '[2602:fc59:b0:64::a29f:c602]:443';
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({}, {endpoint: usEP})};
  delete sent['api/warp/endpoint'];
  await clickWendpoint(usEP);
  assert(sent['api/warp/endpoint'] && sent['api/warp/endpoint'].id === 'w2' &&
    sent['api/warp/endpoint'].endpoint === usEP && el('#toast').textContent === 'endpoint 已换',
    '点选地区预设直接调用 /api/warp/endpoint 切换');
  assert(el('#wmEndpoint').value === usEP &&
    /data-epcountry="美国"[^>]*class="on">美国</.test(el('#wmPresets').innerHTML),
    '地区预设点选后输入框同步且美国按钮高亮');

  // ZeroTrust 身份：官方预设换 ZT 端点，ZT 两组可用、WARP 两组禁用
  const ztNode = Object.assign({}, baseW2, {id: 'w3', name: 'WARP-ZT', zerotrust: true,
    team: 'my-team', endpoint: '162.159.197.2:443'});
  ctx.renderWarp([baseW1, ztNode]);
  assert(el('#warpnodes').innerHTML.includes('ZeroTrust · my-team'), 'ZT 身份卡片带团队标签');
  await clickWact('w3', 'manage');
  await new Promise(r => setTimeout(r, 0));
  const ztHTML = el('#wmPresets').innerHTML;
  assert(ztHTML.includes('data-wendpoint="162.159.197.2:443"') &&
    ztHTML.includes('ZeroTrust IPv6（12）') &&
    ztHTML.includes('data-epgroup="zt_ipv4" data-epcountry="日本"') &&
    ztHTML.includes('WARP IPv6（NAT64）（需普通 WARP 身份）（24）') &&
    (ztHTML.match(/disabled/g) || []).length === 7,
    'ZT 身份预设联动：ZT 组国家按钮可用、WARP 组 7 个国家按钮禁用');
  // ZT 重新生成打开注册弹窗（不静默生成）
  await clickWm('regen');
  assert(el('#warpztbox').classList.contains('open') &&
    el('#warpZTTeam').value === 'my-team' &&
    el('#warpZTSteps').innerHTML.includes('不能静默生成'),
    'ZT 重新生成打开粘贴令牌流程');
  // 注册弹窗元素与步骤文案（web.go 静态 HTML）
  for(const t of ['id="warpZTNew"', 'id="warpztbox"', 'id="warpZTTeam"', 'id="warpZTLogin"',
      'id="warpZTToken"', 'id="warpZTGo"', '查看源代码', '60 秒过期', '粘贴令牌',
      '团队名（填域名前缀，如 团队名.cloudflareaccess.com 中的「团队名」）',
      '令牌是登录凭证，只用自己的团队', '令牌本身不保存',
      'id="warpZTModePaste"', 'id="warpZTModeSvc"', '服务令牌',
      '客户端 ID（以 .access 结尾）', '客户端密钥',
      'id="warpZTClientID"', 'id="warpZTClientSecret"', 'type="password"',
      'id="warpZTSavedBox"', 'id="warpZTSavedInfo"', 'id="warpZTDeleteSaved"',
      '删除已保存信息', '加密保存在面板', '客户端密钥用面板密钥加密落盘'])
    assert(webGoWarp.includes(t), 'ZeroTrust 注册弹窗含：' + t);
  // 服务令牌方式切换：表单显隐、步骤文案、密钥说明（全中文）
  ctx.setWarpZTMode('service');
  assert(el('#warpZTSvcWrap').hidden === false && el('#warpZTPasteWrap').hidden === true &&
    el('#warpZTModeSvc').classList.contains('on') &&
    el('#warpZTSteps').innerHTML.includes('访问控制 &gt; 服务凭据 &gt; 服务令牌') &&
    el('#warpZTSteps').innerHTML.includes('设备配置文件 &gt; 管理') &&
    el('#warpZTSteps').innerHTML.includes('操作选「服务身份验证」、规则类型选「包括」、选择器选「服务令牌」') &&
    el('#warpZTSteps').innerHTML.includes('选「允许」不行') &&
    el('#warpZTSteps').innerHTML.includes('无用户身份') &&
    el('#warpZTRisk').textContent.includes('默认加密保存在面板服务端') &&
    el('#warpZTRisk').textContent.includes('删除已保存信息') &&
    el('#warpZTRisk').textContent.includes('不进日志'),
    'ZT 服务令牌方式切换与步骤文案');
  ctx.setWarpZTMode('paste');
  assert(el('#warpZTPasteWrap').hidden === false && el('#warpZTSvcWrap').hidden === true &&
    el('#warpZTSteps').innerHTML.includes('60 秒过期') &&
    el('#warpZTRisk').textContent.includes('客户端密钥加密落盘'),
    'ZT 切回粘贴令牌方式');

  // ZeroTrust 注册信息默认保存：打开弹窗回填团队名/客户端 ID、密钥只给掩码占位符
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'saved-team', mode: 'service',
    client_id: 'saved.access', has_secret: true, secret_hint: '****9xyz'};
  await ctx.openWarpZT(null);
  assert(el('#warpztbox').classList.contains('open') &&
    el('#warpZTTeam').value === 'saved-team' &&
    el('#warpZTClientID').value === 'saved.access' &&
    el('#warpZTClientSecret').value === '' &&
    el('#warpZTClientSecret').placeholder === '已保存（****9xyz），留空沿用' &&
    el('#warpZTSavedBox').hidden === false &&
    el('#warpZTSavedInfo').textContent.includes('saved-team') &&
    el('#warpZTSavedInfo').textContent.includes('saved.access') &&
    el('#warpZTSavedInfo').textContent.includes('****9xyz') &&
    el('#warpZTDeleteSaved').hidden === false &&
    el('#warpZTSvcWrap').hidden === false,
    '打开 ZT 弹窗回填已保存团队名/客户端 ID 与密钥掩码，显示删除按钮');
  // 重新生成节点且团队与已保存记录对不上：不回填客户端 ID、不宣称留空沿用
  await ctx.openWarpZT({id: 'w3', team: 'node-team', zt_auth: 'service-token'});
  assert(el('#warpZTTeam').value === 'node-team' &&
    el('#warpZTClientID').value === '' &&
    el('#warpZTClientSecret').placeholder === '已保存密钥不适用，填客户端密钥' &&
    el('#warpZTSavedInfo').textContent.includes('saved-team'),
    'saved 团队不匹配时不回填客户端 ID、占位符不宣称留空沿用（保存信息仍标明所属团队）');
  // 不匹配时自己填了客户端 ID、密钥留空：不许沿用旧团队密钥，拦下不发请求
  const ztSentMismatch = {};
  const fetchBeforeMismatch = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ ztSentMismatch[url] = JSON.parse(opts.body); }catch(e){} }
    return fetchBeforeMismatch(url, opts);
  };
  el('#warpZTClientID').value = 'other.access';
  el('#warpZTClientSecret').value = '';
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册'}});
  ctx.fetch = fetchBeforeMismatch;
  assert(!ztSentMismatch['api/warp/zerotrust'] &&
    el('#toast').textContent === '先填客户端密钥' &&
    el('#warpztbox').classList.contains('open'),
    'saved 不匹配且密钥留空时拦下提交，不把旧团队密钥发到新团队');
  // 团队对上时才回填客户端 ID 并宣称留空沿用
  await ctx.openWarpZT({id: 'w3', team: 'saved-team', zt_auth: 'service-token'});
  assert(el('#warpZTTeam').value === 'saved-team' &&
    el('#warpZTClientID').value === 'saved.access' &&
    el('#warpZTClientSecret').placeholder === '已保存（****9xyz），留空沿用',
    'saved 团队对上时回填客户端 ID 并显示留空沿用');
  // 服务令牌模式且已存密钥对得上：密钥留空允许提交并带 use_saved_secret
  const ztSent = {};
  const realFetchZT = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ ztSent[url] = JSON.parse(opts.body); }catch(e){} }
    return realFetchZT(url, opts);
  };
  responses['api/warp/zerotrust'] = {ok: true, nodes: [], zt_saved: true};
  el('#warpZTClientSecret').value = '';
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册'}});
  assert(ztSent['api/warp/zerotrust'] &&
    ztSent['api/warp/zerotrust'].team === 'saved-team' &&
    ztSent['api/warp/zerotrust'].client_id === 'saved.access' &&
    ztSent['api/warp/zerotrust'].client_secret === '' &&
    ztSent['api/warp/zerotrust'].use_saved_secret === true,
    'ZT 服务令牌密钥留空时允许提交并带 use_saved_secret');
  assert(el('#toast').textContent === 'ZeroTrust 身份已重新生成（旧身份链接仍可用）',
    'ZT 留空沿存密钥注册成功提示，实际「' + el('#toast').textContent + '」');
  // 重新打开（非替换模式）后点「删除已保存信息」：DELETE 接口、清空表单、恢复占位符、隐藏状态
  await ctx.openWarpZT(null);
  assert(el('#warpZTTeam').value === 'saved-team' && el('#warpZTSavedBox').hidden === false,
    '删除前重新打开显示已保存状态');
  let ztDelMethod = '';
  ctx.fetch = async (url, opts) => {
    if(url === 'api/warp/zerotrust/saved' && opts && opts.method) ztDelMethod = opts.method;
    return realFetchZT(url, opts);
  };
  responses['api/warp/zerotrust/saved'] = {ok: true};
  const realConfirmSaved = ctx.confirmBox;
  const savedAsks = [];
  let savedAnswer = false;
  ctx.confirmBox = async (text) => { savedAsks.push(text); return savedAnswer; };
  await el('#warpZTDeleteSaved').onclick({currentTarget: el('#warpZTDeleteSaved')});
  assert(savedAsks.length === 1 && savedAsks[0].includes('删除已保存的 Zero Trust 信息') &&
    ztDelMethod === '' && el('#warpZTSavedBox').hidden === false,
    '删已保存信息先弹确认，点取消不调接口');
  savedAnswer = true;
  await el('#warpZTDeleteSaved').onclick({currentTarget: el('#warpZTDeleteSaved')});
  ctx.confirmBox = realConfirmSaved;
  assert(ztDelMethod === 'DELETE', '确认后调用 DELETE /api/warp/zerotrust/saved');
  assert(el('#warpZTTeam').value === '' && el('#warpZTClientID').value === '' &&
    el('#warpZTClientSecret').value === '' &&
    el('#warpZTClientSecret').placeholder === '加密保存在面板' &&
    el('#warpZTSavedBox').hidden === true && el('#warpZTDeleteSaved').hidden === true &&
    el('#toast').textContent === '已删除保存的 Zero Trust 信息',
    '删除已保存信息后清空团队名/客户端 ID/密钥、恢复占位符并隐藏在保存状态');
  ctx.fetch = realFetchZT;
  // 没有已保存记录时：占位符默认、状态区隐藏
  responses['api/warp/zerotrust/saved'] = {saved: false, team: '', mode: '', client_id: '',
    has_secret: false, secret_hint: ''};
  await ctx.openWarpZT(null);
  assert(el('#warpZTTeam').value === '' && el('#warpZTClientID').value === '' &&
    el('#warpZTClientSecret').placeholder === '加密保存在面板' &&
    el('#warpZTSavedBox').hidden === true && el('#warpZTDeleteSaved').hidden === true,
    '没有已保存记录时 ZT 弹窗保持空白且不显示删除按钮');
  delete responses['api/warp/zerotrust/saved'];
  ctx.renderWarp(mkNodes());

  // 删除 / 重新生成：直接执行不弹确认窗，toast 逻辑不变，成功/作废后关闭弹窗并刷新列表
  let confirmCalls = 0;
  const realConfirm = ctx.confirmBox;
  ctx.confirmBox = async () => { confirmCalls++; return false; };
  const delCases = [
    [{ok: true, revoked: true, nodes: []}, '已删除并作废'],
    [{ok: true, revoked: false, revoke_error: 'HTTP 500', nodes: []}, '已删除但作废失败，链接仍可用'],
    [{ok: true, revoked: false, nodes: []}, '旧身份已删除，链接仍可用'],
  ];
  for(const [resp, want] of delCases){
    ctx.renderWarp(mkNodes());
    await clickWact('w1', 'manage');
    assert(el('#warpmanage').classList.contains('open'), '删除前管理弹窗打开');
    responses['api/warp/delete'] = resp;
    await clickWm('delete');
    assert(el('#toast').textContent === want,
      'WARP 删除 toast 应为「' + want + '」，实际「' + el('#toast').textContent + '」');
    assert(!el('#warpmanage').classList.contains('open'), 'WARP 删除（' + want + '）后关闭管理弹窗');
    assert(el('#warpnodes').innerHTML.includes('还没有 WARP 节点'), 'WARP 删除后刷新列表');
  }
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/regen'] = {ok: true, revoked: false, revoke_error: 'HTTP 500', nodes: []};
  await clickWm('regen');
  assert(el('#toast').textContent === '已重新生成，但旧身份作废失败，旧链接仍可用',
    'WARP 重新生成注销失败 toast，实际「' + el('#toast').textContent + '」');
  assert(!el('#warpmanage').classList.contains('open'), 'WARP 重新生成后关闭管理弹窗');
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/regen'] = {ok: true, revoked: true, nodes: [], license_error: 'license 绑定失败'};
  await clickWm('regen');
  assert(el('#toast').textContent === '已重新生成，旧链接已作废；license 绑定失败',
    'WARP 重新生成成功与 license_error 合并一条 toast 不互相覆盖');
  ctx.confirmBox = realConfirm;
  assert(confirmCalls === 0, 'WARP 删除/重新生成不弹确认窗');

  // 二维码弹窗：点开有图、标题带名称/类型、能关
  const qctx2 = vm.createContext({});
  vm.runInContext(fs.readFileSync('web/vendor/qrcode.js', 'utf8'), qctx2);
  ctx.window.qrcode = qctx2.qrcode;
  await ctx.showLinkQR({dataset: {link: 'wg://162.159.192.6:2408?private_key=AAA%3D#WARP'}}, 'WARP WireGuard');
  assert(el('#qrbox').classList.contains('open'), '点二维码开弹窗');
  assert(el('#qrbody').innerHTML.includes('qrimg') && el('#qrbody').innerHTML.includes('<img'), '弹窗内有二维码图');
  assert(el('#qrtitle').textContent.includes('WARP WireGuard') && el('#qrtitle').textContent.includes('WG'), '弹窗标题带节点名称与链接类型');
  ctx.closeModal('qrbox');
  assert(!el('#qrbox').classList.contains('open'), '二维码弹窗关闭可用');
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  await clickWm('qr');
  await flush(30);
  assert(el('#qrbox').classList.contains('open') && el('#qrtitle').textContent.includes('WARP WireGuard'),
    '管理弹窗二维码按钮打开现有二维码弹窗');
  ctx.closeModal('qrbox');

  ctx.renderWarp([]);
  assert(el('#warpnodes').innerHTML.includes('还没有 WARP 节点'), 'WARP 空状态提示');
  // 长链接：列表卡片不再展开，管理弹窗内只显示截断预览，完整链接仍在 data-link
  const longWarp = 'masque://' + 'QUJD'.repeat(200) + '#WARP-MASQUE';
  ctx.renderWarp([{id: 'w3', name: 'WARP-MASQUE', type: 'masque', endpoint: '162.159.198.2:443',
    created_at: '2026-12-16 18:00:00', account_type: 'free', has_license: false, link: longWarp}]);
  const warpLongHTML = el('#warpnodes').innerHTML;
  assert(!warpLongHTML.includes('class="share"') && warpLongHTML.includes('data-link="' + longWarp + '"'),
    'WARP 列表卡片不展开长链接，完整链接保留在 data-link');
  await clickWact('w3', 'manage');
  assert(el('#wmLink').textContent.includes('…（共 ' + longWarp.length + ' 字符）'),
    '管理弹窗内长链接截断预览，完整链接仍可复制');
  assert(el('#wmTags').innerHTML.includes('免费版') && el('#wmThroneBtn').hidden === true && el('#wmJSONBtn').hidden === true,
    '没有 throne/json 的节点不显示对应导出按钮');
  ctx.closeModal('warpmanage');

  // ---- 审计修复覆盖：生成整条 / busy 并发 / 异步覆盖 / 失败路径 / ZT 各分支 ----
  const fetchBeforeNew = ctx.fetch;
  const deferred = () => { let res; const p = new Promise(r => { res = r; }); return {p, res}; };
  const jsonResp = (obj) => ({ok: true, status: 200, json: async () => obj});
  const flushMicro = async () => { await new Promise(r => setTimeout(r, 0)); await new Promise(r => setTimeout(r, 0)); };
  const clickDataClose = async (id) => {
    const fakeBtn = {dataset: {close: id}};
    for(const [t, fn] of docListeners) if(t === 'click')
      await fn({target: {closest: sel => sel === '[data-close]' ? fakeBtn : null}});
  };

  // 生成弹窗整条：打开清残留 → 提交带 name/type/license → 成功合并 license_error
  el('#warpName').value = '旧名字';
  el('#warpLicense').value = 'old-license';
  el('#warpNew').onclick();
  assert(el('#warpbox').classList.contains('open') && el('#warpName').value === '' &&
    el('#warpLicense').value === '', '打开生成弹窗清空名称与 license 残留');
  const genSent = {};
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ genSent[url] = JSON.parse(opts.body); }catch(e){} }
    return fetchBeforeNew(url, opts);
  };
  responses['api/warp/generate'] = {ok: true, nodes: mkNodes(), license_error: 'license 绑定失败：bad key'};
  el('#warpName').value = '新节点';
  el('#warpType').value = 'masque';
  el('#warpLicense').value = 'lic-123';
  await el('#warpGo').onclick({currentTarget: {disabled: false, textContent: '生成', dataset: {}}});
  assert(genSent['api/warp/generate'] && genSent['api/warp/generate'].name === '新节点' &&
    genSent['api/warp/generate'].type === 'masque' &&
    genSent['api/warp/generate'].license === 'lic-123', '生成提交带 name/type/license');
  assert(el('#toast').textContent === 'WARP 节点已生成；license 绑定失败：bad key' &&
    !el('#warpbox').classList.contains('open') && el('#warpLicense').value === '' &&
    el('#warpnodes').innerHTML.includes('WARP-MASQUE'),
    '生成成功与 license_error 合并 toast、关弹窗清 license、刷新列表');
  // 生成失败：弹窗不关、busy 解除、可重试成功
  el('#warpNew').onclick();
  responses['api/warp/generate'] = {error: '注册失败：429'};
  el('#warpLicense').value = 'lic-456';
  await el('#warpGo').onclick({currentTarget: {disabled: false, textContent: '生成', dataset: {}}});
  assert(el('#toast').textContent === '注册失败：429' && el('#warpbox').classList.contains('open') &&
    !ctx.warpBusyModals.warpbox, '生成失败提示错误、弹窗保持打开、busy 解除');
  responses['api/warp/generate'] = {ok: true, nodes: mkNodes()};
  await el('#warpGo').onclick({currentTarget: {disabled: false, textContent: '生成', dataset: {}}});
  assert(el('#toast').textContent === 'WARP 节点已生成' && !el('#warpbox').classList.contains('open'),
    '生成失败后可重试成功');
  // 生成 busy：进行中全部动作按钮禁用（关闭除外）、重复点击不重复提交、完成后恢复
  el('#warpNew').onclick();
  const genDef = deferred();
  let genCalls = 0;
  ctx.fetch = async (url, opts) => {
    if(url === 'api/warp/generate'){ genCalls++; return genDef.p.then(() => jsonResp({ok: true, nodes: mkNodes()})); }
    return fetchBeforeNew(url, opts);
  };
  const genBtnFake = {disabled: false, textContent: '生成', dataset: {}, isConnected: true};
  const genCancelFake = {disabled: false, textContent: '取消', dataset: {}};
  const genCloseFake = {disabled: false, textContent: '', dataset: {close: 'warpbox'}};
  el('#warpbox').querySelectorAll = () => [genBtnFake, genCancelFake, genCloseFake];
  const genPromise = el('#warpGo').onclick({currentTarget: genBtnFake});
  await flushMicro();
  assert(ctx.warpBusyModals.warpbox === true && genCancelFake.disabled === true &&
    genCloseFake.disabled === false, '生成进行中弹窗动作按钮全禁用（关闭按钮除外）');
  await el('#warpGo').onclick({currentTarget: {disabled: false, textContent: '生成', dataset: {}}});
  assert(genCalls === 1, '生成进行中重复点击不重复提交');
  genDef.res();
  await genPromise;
  assert(!ctx.warpBusyModals.warpbox && genCancelFake.disabled === false &&
    genBtnFake.disabled === false && genBtnFake.textContent === '生成',
    '生成完成后 busy 解除、按钮恢复不永久禁用');
  el('#warpbox').querySelectorAll = () => [];
  ctx.fetch = fetchBeforeNew;
  // 关生成弹窗清 license 残留
  el('#warpNew').onclick();
  el('#warpLicense').value = 'lic-secret';
  await clickDataClose('warpbox');
  assert(el('#warpLicense').value === '' && !el('#warpbox').classList.contains('open'),
    '关生成弹窗清空 license 输入残留');

  // 管理弹窗补绑 license：普通身份显示、提交、成功清输入刷新；ZT 身份不显示
  ctx.renderWarp(mkNodes().concat([baseW3]));
  await clickWact('w1', 'manage');
  assert(el('#wmLicenseWrap').hidden === false, '普通 WARP 身份管理弹窗显示补绑 license 入口');
  const licSent = {};
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ licSent[url] = JSON.parse(opts.body); }catch(e){} }
    return fetchBeforeNew(url, opts);
  };
  responses['api/warp/license'] = {ok: true, nodes: mkNodes({has_license: true, account_type: 'unlimited'})};
  el('#wmLicense').value = 'lic-bind-1';
  await clickWm('license');
  assert(licSent['api/warp/license'] && licSent['api/warp/license'].id === 'w1' &&
    licSent['api/warp/license'].license === 'lic-bind-1', '补绑提交 POST /api/warp/license 带 id+license');
  assert(el('#toast').textContent === 'WARP+ license 已绑定' && el('#wmLicense').value === '' &&
    el('#wmTags').innerHTML.includes('WARP+'), '补绑成功提示、清输入、列表/标签刷新');
  responses['api/warp/license'] = {ok: true, nodes: mkNodes(), license_error: 'license 绑定失败：bad'};
  el('#wmLicense').value = 'lic-bind-2';
  await clickWm('license');
  assert(el('#toast').textContent === 'license 绑定失败：bad' &&
    el('#wmLicense').value === 'lic-bind-2' && el('#warpmanage').classList.contains('open'),
    '补绑 license_error 明示失败、保留输入可重试');
  responses['api/warp/license'] = {error: '绑定接口失败'};
  await clickWm('license');
  assert(el('#toast').textContent === '绑定接口失败' && !ctx.warpBusyModals.warpmanage &&
    el('#warpmanage').classList.contains('open'), '补绑接口错误提示、busy 解除、弹窗不关');
  el('#wmLicense').value = '   ';
  delete licSent['api/warp/license'];
  await clickWm('license');
  assert(!licSent['api/warp/license'] && el('#toast').textContent === '先填 WARP+ license',
    '补绑 license 为空时拦下不发请求');
  ctx.renderWarp(mkNodes().concat([baseW3]));
  await clickWact('w3', 'manage');
  await flushMicro();
  assert(el('#wmLicenseWrap').hidden === true, 'ZeroTrust 身份管理弹窗不显示补绑 license 入口');
  el('#wmLicense').value = 'lic-zt';
  await clickWm('license');
  assert(!licSent['api/warp/license'], 'ZeroTrust 身份点补绑不发请求');
  ctx.fetch = fetchBeforeNew;
  // 关管理弹窗清补绑 license 残留
  await clickDataClose('warpmanage');
  assert(el('#wmLicense').value === '', '关管理弹窗清空补绑 license 输入残留');

  // 管理操作失败路径：epsave/transport/delete/probe 失败都提示、弹窗不关、busy 解除
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/endpoint'] = {error: 'endpoint 不合法'};
  el('#wmEndpoint').value = 'bad-endpoint';
  await clickWm('epsave');
  assert(el('#toast').textContent === 'endpoint 不合法' && el('#wmEndpoint').value === 'bad-endpoint' &&
    el('#warpmanage').classList.contains('open') && !ctx.warpBusyModals.warpmanage,
    '保存 endpoint 失败提示、保留输入、弹窗不关、busy 解除');
  await clickWact('w2', 'manage');
  await flushMicro();
  responses['api/warp/transport'] = {error: '传输切换失败'};
  await clickWm('transport', {wtransport: 'h2'});
  assert(el('#toast').textContent === '传输切换失败' && el('#warpmanage').classList.contains('open'),
    '切换传输失败提示且弹窗不关');
  responses['api/warp/delete'] = {error: '删除失败'};
  await clickWm('delete');
  assert(el('#toast').textContent === '删除失败' && el('#warpmanage').classList.contains('open') &&
    !ctx.warpBusyModals.warpmanage, '删除失败提示、弹窗不关、busy 解除（可重试）');
  responses['api/warp/probe'] = {error: '测速失败：无回包'};
  await clickWm('probe');
  assert(el('#toast').textContent === '测速失败：无回包' && el('#wmProbe').hidden === false &&
    el('#wmProbeHint').textContent === '测速失败：无回包' && el('#wmProbeList').innerHTML === '',
    '测速失败在结果区显示失败文案并提示');

  // 管理 busy 并发 + 测速串节点：测速进行中删/点候选都被拦，换节点后旧结果丢弃
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  const probeDef = deferred();
  const busyCalls = [];
  ctx.fetch = async (url, opts) => {
    busyCalls.push(url);
    if(url === 'api/warp/probe')
      return probeDef.p.then(() => jsonResp({ok: true,
        results: [{endpoint: '162.159.192.99:2408', ms: 9}], stats: {tried: 1, answered: 1}}));
    return fetchBeforeNew(url, opts);
  };
  const wmDelFake = {disabled: false, textContent: '删除', dataset: {wmact: 'delete'}};
  const wmCloseFake = {disabled: false, textContent: '关闭', dataset: {close: 'warpmanage'}};
  el('#warpmanage').querySelectorAll = () => [wmDelFake, wmCloseFake];
  const probePromise = clickWm('probe');
  await flushMicro();
  assert(ctx.warpBusyModals.warpmanage === true && wmDelFake.disabled === true &&
    wmCloseFake.disabled === false, '测速进行中管理弹窗动作按钮全禁用（关闭除外）');
  await clickWm('delete');
  await clickWendpoint('162.159.192.99:2408');
  assert(!busyCalls.includes('api/warp/delete') && !busyCalls.includes('api/warp/endpoint'),
    '测速进行中点删除/点候选都被 busy 锁拦下');
  await clickWact('w2', 'manage'); // 关掉换另一个节点
  await flushMicro();
  probeDef.res();
  await probePromise;
  await flushMicro();
  assert(el('#wmName').textContent === 'WARP-MASQUE' && el('#wmProbe').hidden === true &&
    !el('#wmProbeList').innerHTML.includes('162.159.192.99') &&
    !ctx.warpBusyModals.warpmanage && wmDelFake.disabled === false,
    '换节点后旧测速结果丢弃不串节点，busy 解除按钮恢复');
  el('#warpmanage').querySelectorAll = () => [];
  ctx.fetch = fetchBeforeNew;
  // busy 解除后正常测速仍可用（回归）
  await clickWact('w1', 'manage');
  responses['api/warp/probe'] = {ok: true,
    results: [{endpoint: '162.159.192.1:2408', ms: 12}], stats: {tried: 1, answered: 1}};
  await clickWm('probe');
  assert(el('#wmProbeList').innerHTML.includes('162.159.192.1:2408'),
    'busy 解除后测速结果正常渲染到发起节点');

  // endpoint 输入 dirty：异步刷新/端点加载回来不覆盖用户已改输入；换节点才重置
  await clickWact('w2', 'manage');
  await flushMicro();
  el('#wmEndpoint').value = '9.9.9.9:443';
  ctx.renderWarpManage();
  assert(el('#wmEndpoint').value === '9.9.9.9:443', '管理弹窗重渲染不覆盖用户已改的 endpoint');
  await ctx.loadWarpEndpoints(false);
  assert(el('#wmEndpoint').value === '9.9.9.9:443', '端点池异步加载回来不覆盖用户已改的 endpoint');
  await clickWact('w1', 'manage');
  assert(el('#wmEndpoint').value === '162.159.192.6:2408', '换节点打开管理弹窗 endpoint 重置为该节点值');
  // 端点加载失败显示失败文案，不一直加载中；恢复后正常显示
  ctx.warpEpData = null;
  ctx.warpEpLoadError = '';
  responses['api/warp/endpoints'] = {error: '端点接口挂了'};
  await clickWact('w2', 'manage');
  await flushMicro();
  assert(el('#wmPresets').innerHTML.includes('加载失败：端点接口挂了') &&
    !el('#wmPresets').innerHTML.includes('加载中…'), '端点加载失败显示失败文案');
  responses['api/warp/endpoints'] = {groups: warpEpGroups, updated_at: 0, total: 41,
    builtin: true, stale: false, masque_total: 41, nat64_total: 33};
  await ctx.loadWarpEndpoints(false);
  assert(el('#wmPresets').innerHTML.includes('共 41 条'), '端点恢复加载后正常显示条数');

  // ZT 粘贴模式提交 + 注册失败恢复 + revoke_error/saved_error 明示
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'saved-team', mode: 'service',
    client_id: 'saved.access', has_secret: true, secret_hint: '****9xyz'};
  const ztSent2 = {};
  ctx.fetch = async (url, opts) => {
    if(opts && opts.body){ try{ ztSent2[url] = JSON.parse(opts.body); }catch(e){} }
    return fetchBeforeNew(url, opts);
  };
  await ctx.openWarpZT(null);
  el('#warpZTModePaste').onclick();
  el('#warpZTTeam').value = 'paste-team';
  el('#warpZTToken').value = 'tok-abc';
  responses['api/warp/zerotrust'] = {ok: true, nodes: mkNodes()};
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(ztSent2['api/warp/zerotrust'] && ztSent2['api/warp/zerotrust'].team === 'paste-team' &&
    ztSent2['api/warp/zerotrust'].token === 'tok-abc' &&
    !('client_id' in ztSent2['api/warp/zerotrust']),
    'ZT 粘贴模式提交带 team+token、不带客户端 ID');
  assert(el('#toast').textContent === 'ZeroTrust 节点已注册' &&
    !el('#warpztbox').classList.contains('open') && el('#warpZTToken').value === '',
    'ZT 粘贴注册成功关弹窗清 token');
  await ctx.openWarpZT(null);
  el('#warpZTModePaste').onclick();
  el('#warpZTTeam').value = 'paste-team';
  el('#warpZTToken').value = 'tok-expired';
  responses['api/warp/zerotrust'] = {error: '令牌已过期'};
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(el('#toast').textContent === '令牌已过期' && el('#warpztbox').classList.contains('open') &&
    !ctx.warpBusyModals.warpztbox && el('#warpZTToken').value === 'tok-expired',
    'ZT 注册失败提示、弹窗不关、busy 解除、token 保留可重试');
  el('#warpZTToken').value = 'tok-fresh';
  responses['api/warp/zerotrust'] = {ok: true, nodes: mkNodes(), saved_error: '磁盘满'};
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(el('#toast').textContent === 'ZeroTrust 节点已注册；注册信息保存失败：磁盘满',
    'ZT 注册成功但保存失败明示，不一律报成功');
  await ctx.openWarpZT({id: 'w3', team: 'saved-team', zt_auth: 'service-token'});
  responses['api/warp/zerotrust'] = {ok: true, nodes: mkNodes(), revoked: false,
    revoke_error: 'HTTP 500', saved_error: '磁盘满'};
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(el('#toast').textContent.includes('旧身份作废失败，旧链接仍可用') &&
    el('#toast').textContent.includes('注册信息保存失败：磁盘满') &&
    !el('#warpztbox').classList.contains('open'),
    'ZT 重新生成 revoke_error+saved_error 都明示');
  ctx.fetch = fetchBeforeNew;

  // ZT 注册 busy：进行中删 saved/切模式被拦，完成后恢复
  await ctx.openWarpZT(null);
  const ztDef = deferred();
  const ztBusyCalls = [];
  ctx.fetch = async (url, opts) => {
    ztBusyCalls.push(url + (opts && opts.method ? ' ' + opts.method : ''));
    if(url === 'api/warp/zerotrust')
      return ztDef.p.then(() => jsonResp({ok: true, nodes: mkNodes()}));
    return fetchBeforeNew(url, opts);
  };
  const ztDelFake = {disabled: false, textContent: '删除已保存信息', dataset: {}};
  const ztCloseFake = {disabled: false, textContent: '取消', dataset: {close: 'warpztbox'}};
  el('#warpztbox').querySelectorAll = () => [ztDelFake, ztCloseFake];
  const ztPromise = el('#warpZTGo').onclick(
    {currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  await flushMicro();
  assert(ctx.warpBusyModals.warpztbox === true && ztDelFake.disabled === true &&
    ztCloseFake.disabled === false, 'ZT 注册进行中弹窗动作按钮全禁用（关闭除外）');
  const realConfirmBusy = ctx.confirmBox;
  ctx.confirmBox = async () => true;
  await el('#warpZTDeleteSaved').onclick({currentTarget: ztDelFake});
  ctx.confirmBox = realConfirmBusy;
  el('#warpZTModePaste').onclick();
  assert(!ztBusyCalls.some(u => u.includes('DELETE')) &&
    el('#warpZTSvcWrap').hidden === false,
    'ZT 注册进行中删 saved 与切模式都被拦下');
  ztDef.res();
  await ztPromise;
  assert(!ctx.warpBusyModals.warpztbox && ztDelFake.disabled === false,
    'ZT 注册完成后 busy 解除、删除按钮恢复');
  el('#warpztbox').querySelectorAll = () => [];
  ctx.fetch = fetchBeforeNew;

  // ZT saved 后到不覆盖用户已改的 team/client_id/模式；saved 拉取失败给提示
  const savedDef = deferred();
  ctx.fetch = async (url, opts) => {
    if(url === 'api/warp/zerotrust/saved')
      return savedDef.p.then(() => jsonResp({saved: true, team: 'saved-team', mode: 'paste',
        client_id: 'saved.access', has_secret: true, secret_hint: '****9xyz'}));
    return fetchBeforeNew(url, opts);
  };
  const ztOpenPromise = ctx.openWarpZT(null);
  el('#warpZTTeam').value = 'my-team';
  el('#warpZTClientID').value = 'mine.access';
  el('#warpZTModeSvc').onclick();
  savedDef.res();
  await ztOpenPromise;
  assert(el('#warpZTTeam').value === 'my-team' && el('#warpZTClientID').value === 'mine.access' &&
    el('#warpZTSvcWrap').hidden === false &&
    el('#warpZTClientSecret').placeholder === '已保存密钥不适用，填客户端密钥',
    'saved 后到不覆盖用户已改的团队/客户端 ID/模式，占位符按比对显示');
  ctx.fetch = fetchBeforeNew;
  responses['api/warp/zerotrust/saved'] = {error: 'saved 接口挂了'};
  await ctx.openWarpZT(null);
  assert(el('#toast').textContent === '读取已保存信息失败：saved 接口挂了',
    'ZT saved 拉取失败给提示不静默吞');
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'saved-team', mode: 'service',
    client_id: 'saved.access', has_secret: true, secret_hint: '****9xyz'};
  // 关 ZT 弹窗清 token/secret 残留
  el('#warpZTToken').value = 'tok-left';
  el('#warpZTClientSecret').value = 'secret-left';
  await clickDataClose('warpztbox');
  assert(el('#warpZTToken').value === '' && el('#warpZTClientSecret').value === '' &&
    !el('#warpztbox').classList.contains('open'), '关 ZT 弹窗清空 token/secret 输入残留');
  // 长团队名徽标带截断类与 title
  const longTeam = 'a'.repeat(80);
  ctx.renderWarp([Object.assign({}, baseW3, {team: longTeam})]);
  assert(el('#warpnodes').innerHTML.includes('badge acc ztbadge') &&
    el('#warpnodes').innerHTML.includes('title="' + longTeam + '"'),
    '长团队名徽标带 ztbadge 截断类与完整 title');

  // ---- 修后复查回归 ----
  // Esc 取消确认窗时不清 secret（ZT 弹窗还开着）；Esc 真关弹窗时才清
  await ctx.openWarpZT(null);
  el('#warpZTClientSecret').value = 'keep-me';
  const pressEsc = () => {
    // 捕获阶段监听先于冒泡阶段（与真实浏览器一致）
    const ls = docListeners.filter(([t]) => t === 'keydown')
      .sort((a, b) => (b[2] ? 1 : 0) - (a[2] ? 1 : 0));
    for(const [, fn] of ls) fn({key: 'Escape'});
  };
  el('#confirmbox').classList.add('open');
  pressEsc();
  assert(el('#warpZTClientSecret').value === 'keep-me',
    'Esc 取消确认窗不清 ZT secret 输入');
  pressEsc();
  assert(el('#warpZTClientSecret').value === '', 'Esc 关 ZT 弹窗清 secret 输入');
  ctx.closeModal('warpztbox');
  // 客户端 ID 清空后占位符不再宣称留空沿用，填回对上才恢复
  await ctx.openWarpZT(null);
  assert(el('#warpZTClientSecret').placeholder === '已保存（****9xyz），留空沿用',
    '团队+客户端 ID 对上时占位符显示留空沿用');
  el('#warpZTClientID').value = '';
  ctx.applyWarpZTSaved();
  assert(el('#warpZTClientSecret').placeholder === '已保存密钥不适用，填客户端密钥',
    '客户端 ID 清空后占位符不宣称留空沿用');
  el('#warpZTClientID').value = 'saved.access';
  ctx.applyWarpZTSaved();
  assert(el('#warpZTClientSecret').placeholder === '已保存（****9xyz），留空沿用',
    '客户端 ID 填回对上后占位符恢复留空沿用');
  ctx.closeModal('warpztbox');
  // 管理弹窗节点被删自动关闭时清补绑 license
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  el('#wmLicense').value = 'lic-left';
  ctx.renderWarp([]);
  assert(!el('#warpmanage').classList.contains('open') && el('#wmLicense').value === '',
    '节点消失自动关管理弹窗并清 license 残留');
  // 注册进行中重开 ZT 弹窗：注册完成后 saved 状态刷新为新记录、不覆盖当前输入
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'old-team', mode: 'service',
    client_id: 'old.access', has_secret: true, secret_hint: '****old1'};
  await ctx.openWarpZT(null);
  const ztReDef = deferred();
  ctx.fetch = async (url, opts) => {
    if(url === 'api/warp/zerotrust')
      return ztReDef.p.then(() => jsonResp({ok: true, nodes: mkNodes()}));
    return fetchBeforeNew(url, opts);
  };
  const ztRePromise = el('#warpZTGo').onclick(
    {currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  await flushMicro();
  ctx.closeModal('warpztbox');
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'old-team', mode: 'service',
    client_id: 'old.access', has_secret: true, secret_hint: '****old1'};
  await ctx.openWarpZT(null);
  el('#warpZTTeam').value = 'typing-team';
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'new-team', mode: 'service',
    client_id: 'new.access', has_secret: true, secret_hint: '****new2'};
  ztReDef.res();
  await ztRePromise;
  await flushMicro();
  assert(el('#warpztbox').classList.contains('open') &&
    el('#warpZTTeam').value === 'typing-team' &&
    el('#warpZTSavedInfo').textContent.includes('new-team') &&
    el('#warpZTClientSecret').placeholder === '已保存密钥不适用，填客户端密钥',
    '注册中重开弹窗：完成后 saved 状态刷新、不关新弹窗、不覆盖当前输入');
  ctx.fetch = fetchBeforeNew;
  ctx.closeModal('warpztbox');
  // 保存 endpoint 进行中用户又改了输入：完成同步不覆盖新输入
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  const epDef = deferred();
  ctx.fetch = async (url, opts) => {
    if(url === 'api/warp/endpoint')
      return epDef.p.then(() => jsonResp({ok: true, nodes: mkNodes({endpoint: '162.159.192.8:2408'})}));
    return fetchBeforeNew(url, opts);
  };
  el('#wmEndpoint').value = '162.159.192.8:2408';
  const epPromise = clickWm('epsave');
  await flushMicro();
  el('#wmEndpoint').value = '10.0.0.1:2408';
  epDef.res();
  await epPromise;
  assert(el('#wmEndpoint').value === '10.0.0.1:2408' &&
    el('#toast').textContent === 'endpoint 已改',
    '保存进行中改过的 endpoint 输入不被完成同步覆盖');
  ctx.fetch = fetchBeforeNew;

  // ---- 独立回归复查（第二轮）----
  // 落盘+注销都失败：生成/regen/ZT 三处 error 带 node 时弹窗给复制
  const unsavedLink = 'masque://' + 'QUJD'.repeat(60) + '#WARP';
  const unsavedResp = {error: '身份生成了但保存失败、注销也失败，链接已弹窗显示请点复制手动保存：disk full',
    node: {name: 'WARP', type: 'masque', link: unsavedLink, throne: 'throne://add/' + 'QUJD'.repeat(40),
      json: '{"type":"masque-client"}'}};
  const copied2 = [];
  const realCopy2 = ctx.copy;
  ctx.copy = (t, l) => { copied2.push([t, l]); };
  el('#warpNew').onclick();
  responses['api/warp/generate'] = unsavedResp;
  await el('#warpGo').onclick({currentTarget: {disabled: false, textContent: '生成', dataset: {}}});
  assert(el('#logbox').classList.contains('open') &&
    el('#logtext').value.includes('链接预览：') &&
    !el('#logtext').value.includes(unsavedLink) &&
    el('#toast').textContent.includes('保存失败'),
    '生成未保存身份弹窗显示截断预览不全量渲染长链接');
  el('#logcopy').onclick();
  assert(copied2.length === 1 && copied2[0][0].includes(unsavedLink) &&
    copied2[0][0].includes('throne://add/') && copied2[0][1] === '已复制未保存身份',
    '未保存弹窗复制按钮复制完整链接/Throne/JSON');
  ctx.closeModal('logbox');
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/regen'] = unsavedResp;
  await clickWm('regen');
  assert(el('#logbox').classList.contains('open') && !el('#logtext').value.includes(unsavedLink),
    'regen 未保存身份同样弹窗给复制');
  ctx.closeModal('logbox');
  responses['api/warp/zerotrust/saved'] = {saved: false};
  await ctx.openWarpZT(null);
  el('#warpZTModePaste').onclick();
  el('#warpZTTeam').value = 'my-team';
  el('#warpZTToken').value = 'tok-abc';
  responses['api/warp/zerotrust'] = unsavedResp;
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(el('#logbox').classList.contains('open') && !el('#logtext').value.includes(unsavedLink),
    'ZT 未保存身份同样弹窗给复制');
  ctx.closeModal('logbox');
  ctx.copy = realCopy2;

  // saved secret_error：损坏/解密失败显示警告，不当没保存过
  responses['api/warp/zerotrust/saved'] = {saved: false, secret_error: '已保存的注册信息读不了：保存文件损坏'};
  await ctx.openWarpZT(null);
  assert(el('#warpZTSavedBox').hidden === false &&
    el('#warpZTSavedInfo').textContent.includes('损坏') &&
    el('#warpZTDeleteSaved').hidden === false &&
    el('#warpZTClientSecret').placeholder === '已保存密钥不可用，重新填写',
    'saved 文件损坏显示警告与删除按钮，不显示没保存过');
  responses['api/warp/zerotrust/saved'] = {saved: true, team: 'saved-team', mode: 'service',
    client_id: 'saved.access', has_secret: false,
    secret_error: '已保存的客户端密钥解密失败（主密钥换了？），请重新填写'};
  await ctx.openWarpZT(null);
  assert(el('#warpZTSavedInfo').textContent.includes('解密失败') &&
    el('#warpZTDeleteSaved').hidden === false,
    'saved 解密失败显示警告');
  ctx.closeModal('warpztbox');

  // 订阅 warp_error：显示身份文件损坏而非还没有节点
  ctx.renderWarpSub(subUrlPayload({has_warp: false, warp_name: '',
    warp_error: 'WARP 身份文件解析失败（已拒绝继续）'}));
  assert(el('#warpSubStatus').textContent.includes('身份文件损坏') &&
    !el('#warpSubStatus').textContent.includes('还没有 WARP 节点') &&
    el('#warpSubWarpName').textContent.includes('读不了'),
    '订阅弹窗 warp_error 显示身份文件损坏');
  ctx.closeModal('warpsubbox');

  // 删除 message/zt_saved 提醒 + revocable=false 文案
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/delete'] = {ok: true, revoked: false, revocable: false,
    revoke_error: '这条旧身份没存注销凭据，作废不了，旧链接仍可用',
    message: '已保存的 ZeroTrust 服务令牌仍在面板里', zt_saved_secret_remains: true, nodes: []};
  await clickWm('delete');
  assert(el('#toast').textContent.includes('旧链接仍可用') &&
    el('#toast').textContent.includes('不可注销') &&
    el('#toast').textContent.includes('服务令牌仍在') &&
    !el('#toast').textContent.includes('作废失败'),
    '删除 toast 带 saved 密钥残留提醒且不可注销不用作废失败文案，实际「' + el('#toast').textContent + '」');
  // regen revocable=false + endpoint_note
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  responses['api/warp/regen'] = {ok: true, revoked: false, revocable: false,
    revoke_error: '作废不了', endpoint_note: '旧 endpoint 162.159.197.2:443 与新身份不匹配，已改用默认 endpoint 162.159.192.6:2408',
    nodes: mkNodes()};
  await clickWm('regen');
  assert(el('#toast').textContent.includes('旧链接仍可用') &&
    el('#toast').textContent.includes('不可注销') &&
    el('#toast').textContent.includes('已改用默认 endpoint') &&
    !el('#toast').textContent.includes('作废失败'),
    'regen toast 带 endpoint_note 且不可注销文案正确，实际「' + el('#toast').textContent + '」');
  // ZT revocable=false + endpoint_note + saved_error 单层前缀
  responses['api/warp/zerotrust/saved'] = {saved: false};
  await ctx.openWarpZT({id: 'w3', team: 'my-team'});
  el('#warpZTToken').value = 'tok-abc';
  responses['api/warp/zerotrust'] = {ok: true, nodes: mkNodes(), revoked: false, revocable: false,
    revoke_error: '作废不了', endpoint_note: '旧 endpoint 162.159.198.2:443 与新身份不匹配，已改用默认 endpoint 162.159.197.2:443',
    saved_error: '磁盘满'};
  await el('#warpZTGo').onclick({currentTarget: {disabled: false, textContent: '注册', dataset: {}}});
  assert(el('#toast').textContent.includes('不可注销') &&
    el('#toast').textContent.includes('已改用默认 endpoint') &&
    (el('#toast').textContent.match(/注册信息保存失败/g) || []).length === 1 &&
    !el('#toast').textContent.includes('作废失败'),
    'ZT toast 带 endpoint_note、saved_error 单层前缀，实际「' + el('#toast').textContent + '」');

  // busy 只读放行 + 按节点锁：w1 测速中复制/JSON/二维码可用，换 w2 可操作
  ctx.renderWarp(mkNodes());
  await clickWact('w1', 'manage');
  const probeDef2 = deferred();
  const busyCalls2 = [];
  ctx.fetch = async (url, opts) => {
    busyCalls2.push(url);
    if(url === 'api/warp/probe')
      return probeDef2.p.then(() => jsonResp({ok: true, results: [], stats: {tried: 1, answered: 0}}));
    return fetchBeforeNew(url, opts);
  };
  const wmDelFake2 = {disabled: false, textContent: '删除', dataset: {wmact: 'delete'}};
  const wmLinkFake2 = {disabled: false, textContent: '复制链接', dataset: {wmact: 'link'}};
  const wmJsonFake2 = {disabled: false, textContent: '复制 JSON', dataset: {wmact: 'json'}};
  const wmQrFake2 = {disabled: false, textContent: '二维码', dataset: {wmact: 'qr'}};
  el('#warpmanage').querySelectorAll = () => [wmDelFake2, wmLinkFake2, wmJsonFake2, wmQrFake2];
  const copied3 = [];
  ctx.copy = (t, l) => { copied3.push([t, l]); };
  const probePromise2 = clickWm('probe');
  await flushMicro();
  assert(ctx.warpBusyModals.warpmanage === true && wmDelFake2.disabled === true &&
    wmLinkFake2.disabled === false && wmJsonFake2.disabled === false && wmQrFake2.disabled === false,
    'busy 时写按钮禁用、复制/JSON/二维码只读按钮不禁用');
  await clickWm('link');
  await clickWm('json');
  await clickWm('qr');
  await flush(30);
  assert(copied3.length === 2 && el('#qrbox').classList.contains('open'),
    'busy 时复制链接/JSON/二维码只读动作放行');
  ctx.closeModal('qrbox');
  ctx.copy = realCopy2;
  await clickWm('delete');
  assert(!busyCalls2.includes('api/warp/delete'), 'busy 节点写操作仍被拦');
  await clickWact('w2', 'manage');
  await flushMicro();
  assert(wmDelFake2.disabled === false, '换新节点后按钮不被旧操作全锁');
  responses['api/warp/endpoint'] = {ok: true, nodes: mkNodes({}, {endpoint: '162.159.198.10:443'})};
  el('#wmEndpoint').value = '162.159.198.10:443';
  await clickWm('epsave');
  assert(busyCalls2.includes('api/warp/endpoint') &&
    el('#toast').textContent === 'endpoint 已改',
    '旧节点操作进行中新节点可正常保存 endpoint');
  probeDef2.res();
  await probePromise2;
  await flushMicro();
  assert(!ctx.warpBusyModals.warpmanage, '全部操作完成后 busy 解除');
  el('#warpmanage').querySelectorAll = () => [];
  ctx.fetch = fetchBeforeNew;

  ctx.fetch = realFetchW;
  ctx.renderWarp([]);
}

// ---- Reality 偷自己伪装站（v1.7.38）----
{
  ctx.renderSelfSteal({
    enabled: true, domain: 'drive.example.com', service: 'cloudreve', nginx_port: 8443,
    cert_domains: ['drive.example.com'],
    services: [
      {id: 'speedtest', label: '测速站', installed: true, active: false},
      {id: 'filebrowser', label: 'File Browser 网盘', installed: false, active: false},
      {id: 'cloudreve', label: 'Cloudreve 云盘', installed: true, active: true,
       version: '4.19.1', admin: 'admin@cloudreve.org', password: 'testpass123'},
    ],
  });
  const ssHTML = el('#nSelfStealBox').innerHTML;
  assert(ssHTML.includes('Cloudreve') && ssHTML.includes('drive.example.com'),
    '偷自己管理区显示当前服务与域名');
  assert(!ssHTML.includes('hintline') && !ssHTML.includes('class="sub"'), '偷自己管理区没有说明文字');
  assert(ssHTML.includes('admin@cloudreve.org') && ssHTML.includes('testpass123'),
    '偷自己区显示网盘管理员账号密码');
  assert(ssHTML.includes('测速站') && ssHTML.includes('File Browser 网盘') && ssHTML.includes('Cloudreve 云盘'),
    '伪装站三选一都在');
  // 日志按钮已删（点开日志为空，用户删的），不恢复；处理代码一并清掉。
  assert(ssHTML.includes('data-ssact="enable"') && ssHTML.includes('data-ssact="disable"')
    && ssHTML.includes('data-ssact="password"') && !ssHTML.includes('data-ssact="log"'),
    '偷自己区有切换/关闭/改密码按钮，无日志按钮');
  assert(!adminJs.includes('/api/selfsteal/log'),
    '伪装站日志点击死代码已清');
  // v1.7.43：伪装站后面有「更新伪装站」按钮，走更新接口。
  assert(ssHTML.includes('data-ssact="update"') && ssHTML.includes('更新伪装站'),
    '偷自己区有更新伪装站按钮');
  assert(fs.readFileSync('web/admin.js', 'utf8').includes("postJSON('/api/selfsteal/update'"),
    '更新伪装站按钮调更新接口');
  // v1.7.44：进程在跑但站点打不开显示异常（不报运行中），并提示
  // 点更新伪装站修复；更新按钮在开启状态下无条件可见。
  ctx.renderSelfSteal({
    enabled: true, domain: 'cesu.example.com', service: 'speedtest', nginx_port: 8443,
    mode: 'sni', stream_installed: true, reachable: false,
    health_error: '伪装站经 nginx 打不开',
    cert_domains: ['cesu.example.com'],
    services: [
      {id: 'speedtest', label: '测速站', installed: true, active: true},
      {id: 'filebrowser', label: 'File Browser 网盘', installed: false, active: false},
      {id: 'cloudreve', label: 'Cloudreve 云盘', installed: false, active: false},
    ],
  });
  const badHTML = el('#nSelfStealBox').innerHTML;
  assert(badHTML.includes('异常：打不开') && !badHTML.includes('>运行中<'),
    '打不开时显示异常不报运行中');
  assert(badHTML.includes('点「更新伪装站」自动修复')
    && badHTML.includes('data-ssact="update"'),
    '异常时提示更新修复且更新按钮可见');
  ctx.renderSelfSteal({
    enabled: true, domain: 'cesu.example.com', service: 'speedtest', nginx_port: 8443,
    reachable: true, cert_domains: ['cesu.example.com'],
    services: [
      {id: 'speedtest', label: '测速站', installed: true, active: true},
      {id: 'filebrowser', label: 'File Browser 网盘', installed: false, active: false},
      {id: 'cloudreve', label: 'Cloudreve 云盘', installed: false, active: false},
    ],
  });
  assert(el('#nSelfStealBox').innerHTML.includes('>运行中<')
    && el('#nSelfStealBox').innerHTML.includes('data-ssact="update"'),
    '可达时显示运行中且更新按钮可见');
  // SNI 分流模式：明示共用方式、后端端口与来源 IP 代价。
  ctx.renderSelfSteal({
    enabled: true, domain: 'drive.example.com', service: 'speedtest', nginx_port: 8443,
    mode: 'sni', stream_installed: true, reality_port: 18443, https_port: 18444,
    cert_domains: ['drive.example.com'],
    services: [
      {id: 'speedtest', label: '测速站', installed: true, active: true},
      {id: 'filebrowser', label: 'File Browser 网盘', installed: false, active: false},
      {id: 'cloudreve', label: 'Cloudreve 云盘', installed: false, active: false},
    ],
  });
  const sniHTML = el('#nSelfStealBox').innerHTML;
  assert(sniHTML.includes('SNI 分流'), '偷自己区标出 SNI 分流模式');
  // SNI 说明文案已精简为标签（后端端口/透传细节不再展示），断言同步现状。
  assert(sniHTML.includes('SNI 分流') && !sniHTML.includes('127.0.0.1:18444'),
    'SNI 分流只标标签，不展示后端端口说明');
  // 关闭伪装站要提示 SNI 节点会断连（v1.7.45），并说明默认 SNI 分流保留。
  assert(adminJs.includes('SNI 分流的偷自己节点（对外 443）会断连'),
    '关闭伪装站确认框提示 SNI 节点会断连');
  assert(adminJs.includes('443 SNI 分流和原有站点保留不动'),
    '关闭伪装站确认框说明 443 分流保留');
  ctx.renderSelfSteal({enabled: false, domain: '', service: '', nginx_port: 8443,
    cert_domains: [], services: [
      {id: 'speedtest', label: '测速站', installed: true, active: false},
      {id: 'filebrowser', label: 'File Browser 网盘', installed: false, active: false},
      {id: 'cloudreve', label: 'Cloudreve 云盘', installed: false, active: false},
    ]});
  assert(el('#nSelfStealBox').innerHTML.includes('未开启')
    && el('#nSelfStealBox').innerHTML.includes('还没有域名证书'),
    '偷自己未开启且没证书时标出');
  // v1.7.40：节点页独立伪装站卡片已删，管理区只在偷自己节点弹窗里。
  const webGo = fs.readFileSync('web.go', 'utf8');
  assert(!webGo.includes('id="selfsteal"') && !webGo.includes('id="sscount"')
    && !webGo.includes('id="ssRefresh"'), '节点页没有独立偷自己伪装站卡片');
  const realityNode = { file: 'vless-reality-1.json', kind: 'vless-reality', number: 1,
    tag: 'vless-reality-1', protocol: 'vless', port: 443, reality: true, sni: 'www.iij.ad.jp',
    users: [{ name: 'vless-user1', uuid: 'u' }], port_ok: { tcp: true, udp: false },
    cdn_domains: [], links: [] };
  const ssSheet = ctx.nodeSheetHTML(Object.assign({}, realityNode,
    { self_steal: true, self_steal_mode: 'sni', sni: 'drive.example.com' }), '{}');
  assert(ssSheet.includes('id="nSelfStealBox"') && ssSheet.includes('偷自己伪装站')
    && !ssSheet.includes('Reality 伪装域名') && !ssSheet.includes('切回普通 Reality')
    && ssSheet.includes('id="nPortOpen" disabled') && ssSheet.includes('id="nFwOpen"') && ssSheet.includes('id="nProvOpen"'),
    'SNI 分流偷自己节点：有伪装站区、无改 SNI；三按钮保留但修改端口禁用');
  const ssDirect = ctx.nodeSheetHTML(Object.assign({}, realityNode,
    { self_steal: true, self_steal_mode: 'direct', sni: 'drive.example.com' }), '{}');
  assert(ssDirect.includes('切回普通 Reality') && ssDirect.includes('id="nSNISave"')
    && ssDirect.includes('id="nPortOpen"') && !ssDirect.includes('id="nPortOpen" disabled'), '直连偷自己节点能切回普通 Reality 且可改端口');
  const plainSheet = ctx.nodeSheetHTML(realityNode, '{}');
  assert(!plainSheet.includes('nSelfStealBox'), '普通 Reality 节点管理里没有伪装站区');
}

// ---- 出口导出到手机 ----
{
  const realFetchOvpn = ctx.fetch;
  // v1.7.34：只给 .ovpn 下载与复制配置。ovpn:// 链接没有手机客户端认，
  // 整份配置也超出二维码容量，v1.7.32 的链接/二维码按钮全是死路。
  const longConfig = 'client\nremote vpn123456789.opengw.net 1194\n<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n<ca>\n'
    + 'MIIB'.repeat(600) + '\n</ca>\n';
  ctx.fetch = async (url, opts) => {
    if (String(url).startsWith('api/exits/export?slot=0')) return { ok: true, status: 200, json: async () => ({
      name: '🇯🇵 日本 1.2.3.4', file_name: 'JP-vpn123456789.opengw.net.ovpn',
      config: longConfig,
    })};
    if (String(url).startsWith('api/exits/export')) return { ok: false, status: 400,
      json: async () => ({ error: '这个出口没有存配置原文，重新创建出口后再导出' }) };
    return realFetchOvpn(url, opts);
  };
  vm.runInContext(`view = {exits:[{slot:0, port:1080, country:'日本', host:'vpn123456789.opengw.net', status:'up', exit_ip:'1.2.3.4', socks_user:'u1', socks_pass:'p1', rules:[]}], rules:[], inbounds:[], public_ip:'5.6.7.8'}; renderExits();`, ctx);
  assert(el('#list').innerHTML.includes('data-ovpn="0"') && el('#list').innerHTML.includes('导出到手机'),
    '出口卡片有导出到手机按钮');
  await ctx.openExitExport(0);
  assert(el('#ovpnbox').classList.contains('open'), '点导出开弹窗');
  assert(el('#ovtext').value === longConfig, '弹窗配置文本是完整配置');
  let wroteOvpn = null;
  const toastHist = [];
  const toastEl = el('#toast');
  Object.defineProperty(toastEl, 'textContent', {
    get(){ return this._tc || ''; },
    set(v){ this._tc = v; toastHist.push(v); },
  });
  ctx.navigator = {clipboard: {writeText: async (t) => { wroteOvpn = t; }}};
  win.isSecureContext = true;
  el('#ovcopy').onclick();
  await new Promise(r => setTimeout(r, 10));
  assert(wroteOvpn === longConfig, '复制配置：剪贴板严格等于完整配置');
  assert(toastHist.includes('配置已复制'), '复制配置成功有 toast');
  const adminCssOvpn = fs.readFileSync('web/admin.css', 'utf8');
  assert(adminCssOvpn.includes('#ovpnbox .sheet .body{flex:1 1 auto;min-height:0;overflow:auto}') &&
    adminCssOvpn.includes('#ovpnbox .sheet .head,#ovpnbox .sheet .foot{flex:none}') &&
    adminCssOvpn.includes('#ovpnbox textarea.code{width:100%;box-sizing:border-box;min-height:160px;max-height:50vh}'),
    '导出弹窗 body 内部滚动、按钮区固定、配置框封顶');
  const webGoOvpn = fs.readFileSync('web.go', 'utf8');
  const ovBox = webGoOvpn.slice(webGoOvpn.indexOf('id="ovpnbox"'), webGoOvpn.indexOf('id="rulebox"'));
  assert(!webGoOvpn.includes('id="exportAll"') && !webGoOvpn.includes('导出链接'),
    '出口页顶部不再有导出链接按钮');
  const appJsNoExport = fs.readFileSync('web/app.js', 'utf8');
  assert(!appJsNoExport.includes('exportAll') && appJsNoExport.includes('data-ovpn'),
    '导出链接处理逻辑已删，出口卡片导出到手机按钮还在');
  assert(ovBox.includes('下载 .ovpn') && ovBox.includes('复制配置'), '导出弹窗有下载与复制配置');
  assert(!ovBox.includes('二维码') && !ovBox.includes('复制链接') && !ovBox.includes('ovpn://') &&
    !ovBox.includes('class="hint"'), '导出弹窗不再有链接/二维码/提示文案');
  ctx.closeModal('ovpnbox');
  await ctx.openExitExport(1);
  assert(el('#toast').textContent.includes('重新创建出口后再导出'), '存量无配置时提示重新创建');
  assert(!el('#ovpnbox').classList.contains('open'), '导出失败不开弹窗');
  ctx.fetch = realFetchOvpn;
  // v1.7.52：选 warp-40000 保存时提示自动安装，保存结果 notice 进 toast
  assert(appJsNoExport.includes("body.outbound === 'warp-40000'") &&
    appJsNoExport.includes('warp 出站没装后端时会自动安装'),
    '选 warp 出站保存时有自动安装提示');
  assert(appJsNoExport.includes('saved.notice') && appJsNoExport.includes("'已保存。' + saved.notice"),
    '保存结果的补装说明进 toast');
}

// ---- WireGuard 分流规则与限速页 ----
vm.runInContext(`view = {
  exits: [{host: 'jp.example.com', label: '日本', status: 'up'}],
  inbounds: [
    {tag: 'vless-ws-1', protocol: 'vless', port: 23457, users: ['alice']},
    {tag: 'wireguard-1', protocol: 'wireguard', port: 51820, users: []},
  ],
  rules: [{id: 1, name: 'WG 走日本', enabled: true, active: true, all: true,
    users: [], inbound_tags: ['wireguard-1'], missing_inbound_tags: [],
    exit: 'jp.example.com', exit_host: 'jp.example.com', exit_label: '日本', exit_state: 'up'}],
  outbounds: [], rule_sets: [], public_ip: '5.6.7.8',
}; renderRules();`, ctx);
assert(el('#rules').innerHTML.includes('wireguard-1') && el('#rules').innerHTML.includes('WireGuard 整节点'),
  '规则列表显示 WireGuard 整节点芯片');
ctx.openRule(1);
assert(!el('#rwgwrap').hidden, '规则编辑器显示 WireGuard 节点区');
assert(el('#rwg').innerHTML.includes('value="wireguard-1"') && el('#rwg').innerHTML.includes('checked'),
  '规则编辑器 WireGuard 节点已勾选');
ctx.closeModal('rulebox');

vm.runInContext(`users = {users: [
  {name: 'alice', inbounds: ['wireguard-1'], wg_only: true, has_wg: true, total: 0, period_total: 0, rules: 0},
], traffic_ready: true, speed_ready: true}; curUser = 'alice'; renderUsers(); fillUser();`, ctx);
assert(el('#users').innerHTML.includes('WireGuard 不支持'), '限速页 WG-only 用户显示不支持');
assert(el('#uspeedcur').textContent.includes('已禁用'), '限速弹窗说明 WG-only 入口已禁用');
assert(el('#uspeedsave').disabled && el('#utrafsave').disabled && el('#uspeed').disabled,
  '限速弹窗 WG-only 保存入口禁用');
// ---- 到期时间 / 设备连接数量 ----
{
  ctx.subsState = { subs: [{
    name: 'carol', uuid: 'u-3', path: '/ghi', sub_url: 'https://sub.example.com/ghi',
    protocols: [], disabled_in: ['vless-1.json'], links: [], has_sub: true, has_nginx: true,
    traffic_used: 0, limit_bytes: 0, limit_on: false, speed_text: '',
    expire_at: '2026-12-01', expired: true, days_left: 0, ip_limit: 2, online_ips: ['1.1.1.1'],
  }, {
    name: 'dave', uuid: 'u-4', path: '/jkl', sub_url: 'https://sub.example.com/jkl',
    protocols: ['vless-1'], links: [], has_sub: true, has_nginx: true,
    traffic_used: 0, limit_bytes: 0, limit_on: false, speed_text: '',
    expire_at: '2027-01-31', expired: false, days_left: 44, ip_limit: 0,
  }], nodes: [] };
  ctx.renderSubs();
  const h = el('#subs').innerHTML;
  assert(h.includes('已过期'), '过期用户卡片标已过期');
  assert(h.includes('设备连接数量上限 2') && !h.includes('IP 上限'), '用户卡片显示设备连接数量上限');
  assert(h.includes('到期 2027-01-31') && h.includes('剩余 44 天'), '用户卡片显示到期日与剩余天数');

  vm.runInContext('users = ' + JSON.stringify({ users: [{
    name: 'carol', inbounds: [], missing: true, total: 0, period_total: 0, rules: 0,
    expire_at: '2026-12-01', expired: true, days_left: 0, ip_limit: 2, online_ips: ['1.1.1.1', '2.2.2.2'],
  }], traffic_ready: true, speed_ready: true }), ctx);
  ctx.renderUsers();
  const uh = el('#users').innerHTML;
  assert(uh.includes('已过期（2026-12-01）'), '用户列表标已过期');
  assert(uh.includes('设备连接数量上限 2') && uh.includes('在线 2 个 IP'), '用户列表显示设备连接数量上限与在线数');

  await ctx.openUser('carol');
  assert(el('#uexpire').value === '2026-12-01', '限速/流量弹窗填入到期日');
  assert(el('#uiplimit').value === '2', '限速/流量弹窗填入设备连接数量上限');
  assert(el('#uexpcur').textContent.includes('已过期') && el('#uexpcur').textContent.includes('1.1.1.1'),
    '弹窗显示已过期与在线 IP');
  const webGoExp = fs.readFileSync('web.go', 'utf8');
  assert(webGoExp.includes('id="uexpire"') && webGoExp.includes('id="uiplimit"') &&
    webGoExp.includes('id="uexpsave"') && webGoExp.includes('id="uexpdel"'),
    '弹窗有到期/设备连接数量输入与保存/清除按钮');
  const appJsExp = fs.readFileSync('web/app.js', 'utf8');
  assert(appJsExp.includes("userPost('/api/users/limit'"), '保存到期/设备连接数量走 /api/users/limit');
  // 用户级设备连接数量挂在 CDN / 隧道 / SNI 节点上的诚实警告（旧内核）：
  // 用户列表与弹窗提示都显示。
  vm.runInContext('users = ' + JSON.stringify({ users: [{
    name: 'carol', inbounds: [], missing: true, total: 0, period_total: 0, rules: 0,
    expire_at: '2026-12-01', expired: true, days_left: 0, ip_limit: 2, online_ips: ['1.1.1.1'],
  }], traffic_ready: true, speed_ready: true,
  user_ip_limit_warn: '警告：已有用户启用设备连接数量上限，但节点开了 CDN，当前内核不支持真实 IP 还原（trusted_source_header）' }), ctx);
  ctx.renderUsers();
  assert(el('#users').innerHTML.includes('警告：已有用户启用设备连接数量上限'), '用户列表显示设备连接数量警告');
  ctx.fillUser();
  assert(el('#uexpcur').textContent.includes('警告：已有用户启用设备连接数量上限'), '用户弹窗设备连接数量提示显示警告');
}

// ---- v1.7.63：自签指纹展示 / 添加节点缺项 / 分组折叠卡片 ----
{
  const webGoFp = fs.readFileSync('web.go', 'utf8');
  for (const title of ['传输与安全细项', '高级选项：网络 / 出站 / 限额'])
    assert(webGoFp.includes(title), '添加入站有折叠分组卡片：' + title);
  assert(webGoFp.includes('<details class="fgrp nccard ncdetails" id="ncDetailMore">') &&
    webGoFp.includes('<details class="fgrp nccard ncdetails" id="ncDetailAdv">'), '细项与高级选项默认折叠（details）');
  const advHtml = webGoFp.slice(webGoFp.indexOf('id="ncDetailAdv"'));
  const advBlock = advHtml.slice(0, advHtml.indexOf('</details>'));
  for (const id of ['ncListenWrap', 'ncListen', 'ncExternalPort', 'ncExternalHost', 'ncListenQuick'])
    assert(advBlock.includes('id="' + id + '"'), '监听地址 / 外部代理端口 / 外部代理地址移进高级选项：' + id);
  assert(!webGoFp.includes('ncListenHints') && !webGoFp.includes('<datalist'), '监听地址不再用 datalist');
  assert(fs.readFileSync('web/admin.css', 'utf8').includes('#nodecreate .ncquick button'), '监听地址快捷按钮有样式');
  for (const id of ['ncRemark', 'ncListen', 'ncExternalHost', 'ncExternalPort', 'ncPath', 'ncHost',
    'ncXHTTPMode', 'ncServiceName', 'ncTFO', 'ncALPN', 'ncTLSMin', 'ncTLSMax', 'ncDisableSNI',
    'ncAllowInsecure', 'ncECH', 'ncRealityFP', 'ncRealityPriv', 'ncRealityPub', 'ncRealityRegen',
    'ncRealityShortIDs', 'ncRealityMaxDiff', 'ncSniff', 'ncBoundOutbound', 'ncTrafficGB', 'ncExpireDays', 'ncCertFp'])
    assert(webGoFp.includes('id="' + id + '"'), '添加入站新字段存在：' + id);
  const cssFp = fs.readFileSync('web/admin.css', 'utf8');
  assert(cssFp.includes('#nodecreate .ncdetails>summary'), '折叠卡片标题有样式');
  assert(cssFp.includes('.certfp .fpval') && cssFp.includes('.certfp .fpbtns button'), '指纹块与复制按钮有样式');

  // 证书列表：自签证书卡片直接显示指纹 + 复制指纹
  ctx.infraState = Object.assign({}, ctx.infraState, { certs: [{
    domain: 'self.example.com', cert_path: '/root/cert/self.example.com/fullchain.pem', key_path: '/k.pem',
    not_after: '2036-01-01 00:00', days: 3650, self_signed: true, issuer: 'self.example.com', used_by: [],
    renewable: true, auto_renew: 'na', sha256: 'aabbcc', sha256_colon: 'AA:BB:CC', pin_sha256: 'AA%3ABB%3ACC',
    spki_sha256: 'SPKI-BASE64==',
  }] });
  ctx.renderCerts();
  const certFpHtml = el('#certs').innerHTML;
  assert(certFpHtml.includes('AA:BB:CC'), '自签证书卡片显示 SHA256 指纹');
  assert(certFpHtml.includes('data-cact="fp"') && certFpHtml.includes('复制指纹'), '自签证书卡片有复制指纹按钮');
  assert(certFpHtml.includes('data-copy="AA%3ABB%3ACC"') && certFpHtml.includes('data-copy="SPKI-BASE64=="'),
    '证书卡片可复制 pinSHA256 与 SPKI');

  // 节点详情：自签证书节点显示指纹与一键复制
  const selfNodeDetail = {
    file: 'hysteria2-1.json', kind: 'hysteria2', tag: 'hysteria2-1', protocol: 'hysteria2', port: 23456,
    users: [], port_ok: { tcp: false, udp: true }, cdn_domains: [], links: [], tls: true,
    cert_eligible: true, cert_domain: '自签证书', cert_kind: 'self',
    cert_sha256: 'aabbcc', cert_sha256_colon: 'AA:BB:CC', cert_pin_sha256: 'AA%3ABB%3ACC', cert_spki_sha256: 'SPKI==',
  };
  ctx.nodeCertOpts = { current: { domain: '自签证书', kind: 'self', days: 3650 } };
  const selfSheet = ctx.nodeSheetHTML(selfNodeDetail, '{}');
  assert(selfSheet.includes('AA:BB:CC') && selfSheet.includes('复制 SPKI') && selfSheet.includes('data-copy="AA%3ABB%3ACC"'),
    '节点详情自签证书显示指纹并可复制');

  // 添加节点：自签证书选中已有证书显示指纹，新域名提示自动生成
  const savedNodesStateFp = ctx.nodesState;
  const savedSrvDataFp = Object.assign({}, ctx.srvData);
  ctx.nodesState = {
    nodes: [], kinds: [], reality_sites: ['www.iij.ad.jp'], cert_domains: ['node.example.com'], quick: [], public_ip: '203.0.113.9',
    vision_enc: false,
    combos: {
      protocols: [{ id: 'vless', label: 'VLESS' }, { id: 'tuic', label: 'TUIC' }, { id: 'hysteria2', label: 'Hysteria2' }],
      combos: comboRows,
      transport_labels: { tcp: 'TCP', ws: 'WebSocket', http: 'HTTP', grpc: 'gRPC', quic: 'QUIC', httpupgrade: 'HTTPUpgrade', xhttp: 'XHTTP', 'xhttp-udp': 'XHTTP (UDP)', native: '原生' },
      security_labels: { none: '无', tls: 'TLS', reality: 'Reality' },
      transport_order: ['tcp', 'ws', 'http', 'grpc', 'quic', 'httpupgrade', 'xhttp', 'xhttp-udp', 'native'],
    },
    self_shared: { domain: 'self', label: '自签证书（共享）', days: 3650, sha256: '1122', sha256_colon: '11:22:33', pin_sha256: '11%3A22%3A33', spki_sha256: 'SPKI-SHARED==' },
    self_certs: [{ domain: 'self.example.com', label: 'self.example.com（自签）', days: 3000, sha256: '4455', sha256_colon: '44:55:66', pin_sha256: '44%3A55%3A66', spki_sha256: 'SPKI-DOM==' }],
    outbound_options: [{ tag: 'direct', type: 'direct', note: '直连' }, { tag: 'exit:jp.example.com', type: 'exit', note: '代理出口 · 日本' }],
  };
  ctx.srvData.nodes = ctx.srvCur; ctx.srvData.selfsteal = ctx.srvCur;
  await ctx.openNodeCreate();
  assert(el('#ncBoundOutbound').innerHTML.includes('direct') && el('#ncBoundOutbound').innerHTML.includes('exit:jp.example.com'),
    '高级选项列出可绑定出站与代理出口');
  assert(el('#ncDetailMore').open === false && el('#ncDetailAdv').open === false, '细项与高级选项默认折叠');
  assert(el('#ncListenQuick').innerHTML.includes('data-nclisten="::"') && el('#ncListenQuick').innerHTML.includes('data-nclisten="0.0.0.0"') && el('#ncListenQuick').innerHTML.includes('data-nclisten="127.0.0.1"') && el('#ncListenQuick').innerHTML.includes('data-nclisten="203.0.113.9"'),
    '监听地址快捷按钮列出 :: / 0.0.0.0 / 127.0.0.1 / 本机公网 IP');
  el('#ncListen').value = '';
  el('#ncListenQuick').onclick({ target: { closest: () => ({ dataset: { nclisten: '127.0.0.1' } }) } });
  assert(el('#ncListen').value === '127.0.0.1', '点监听地址快捷按钮直接填入输入框');
  el('#ncListen').value = '::';
  el('#ncProto').value = 'tuic'; ctx.updateComboProto();
  el('#ncTransport').value = 'native'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  assert(el('#ncTLSOptions').hidden === true, 'TUIC 原生 QUIC 不显示自定义 TLS 细项');
  assert(el('#ncDetailMore').hidden === true, 'TUIC 没有可展开的细项时整张折叠卡片藏起（不留空盒子）');
  assert(el('#ncQuotaGrid').hidden === false, 'TUIC 显示限额字段');
  const ncCertOpts = el('#ncDomain').innerHTML.match(/<option/g) || [];
  assert(ncCertOpts.length === 2 && el('#ncDomain').innerHTML.includes('>自签证书（自动生成）</option>') && el('#ncDomain').innerHTML.includes('>node.example.com</option>'),
    '自签类入站证书下拉只有自签证书（自动生成）一项自签选项 + 已有域名证书');
  assert(!el('#ncDomain').innerHTML.includes('self:') && !el('#ncDomain').innerHTML.includes('自签证书（共享）') && !el('#ncDomain').innerHTML.includes('自签 · '),
    '自签证书下拉不再列 self:shared / self:域名 项');
  el('#ncDomain').value = ''; el('#ncSelfDomain').value = 'self.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncSelfDomainWrap').hidden === false, '选自签证书（自动生成）时显示自签域名输入框');
  assert(el('#ncCertFp').hidden === false && el('#ncCertFp').innerHTML.includes('44:55:66') && el('#ncCertFp').innerHTML.includes('SPKI-DOM==') && el('#ncCertFp').innerHTML.includes('复制 fingerprint'),
    '填已有自签域名直接展示对应指纹与复制按钮');
  el('#ncSelfDomain').value = 'brand-new.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncCertFp').innerHTML.includes('创建时自动生成 10 年自签证书并写入链接指纹'), '新自签域名提示创建时自动生成并写入指纹');
  el('#ncSelfDomain').value = ''; ctx.renderNcCertFp();
  assert(el('#ncCertFp').innerHTML.includes('11:22:33') && el('#ncCertFp').innerHTML.includes('复制 fingerprint'),
    '自签域名留空时回退展示共享自签证书指纹');
  el('#ncDomain').value = 'node.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncCertFp').hidden === true && el('#ncSelfDomainWrap').hidden === true, '选了域名 CA 证书时不显示自签域名与指纹');

  // 传输 / TLS / Reality 细项动态显隐
  el('#ncProto').value = 'vless'; ctx.updateComboProto();
  el('#ncTransport').value = 'xhttp'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  el('#ncDomain').value = 'node.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncPathWrap').hidden === false && el('#ncHostWrap').hidden === false && el('#ncXHTTPModeWrap').hidden === false,
    'XHTTP 显示 path / host / mode');
  assert(el('#ncTLSOptions').hidden === false && el('#ncRealityOptions').hidden === true, 'VLESS XHTTP TLS 显示 TLS 细项');
  assert(el('#ncDetailMore').hidden === false && el('#ncTransportDetail').classList.contains('ncf'), 'XHTTP 打开细项卡片且第一个可见区块去掉上分隔线');
  el('#ncTransport').value = 'grpc'; ctx.updateComboTransport();
  assert(el('#ncServiceNameWrap').hidden === false && el('#ncPathWrap').hidden === true, 'gRPC 只显示 service_name');
  el('#ncTransport').value = 'tcp'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'reality'; ctx.updateComboFields();
  assert(el('#ncRealityOptions').hidden === false && el('#ncTLSOptions').hidden === true && el('#ncXHTTPModeWrap').hidden === true,
    'Reality 显示 Reality 细项、隐藏 TLS 细项');
  assert(el('#ncRealityOptions').classList.contains('ncf') === false && el('#ncTransportDetail').classList.contains('ncf'),
    'Reality 节点首个可见区块仍是不带重复分隔线的传输细项');

  // 提交体：新字段全部进请求
  let fpCreateBody = null;
  const fpStateBase = ctx.nodesState;
  const realFetchFp = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nodes/create' && opts && opts.body) {
      fpCreateBody = JSON.parse(opts.body);
      return { ok: true, status: 200, json: async () => ({ node: { tag: 'ok-1' } }) };
    }
    if (url === 'api/nodes') {
      return { ok: true, status: 200, json: async () => ({
        nodes: [], kinds: [], reality_sites: ['www.iij.ad.jp'], cert_domains: ['node.example.com'], quick: [],
        public_ip: '203.0.113.9', vision_enc: false, combos: fpStateBase.combos,
        self_shared: fpStateBase.self_shared, self_certs: fpStateBase.self_certs,
        outbound_options: fpStateBase.outbound_options,
      }) };
    }
    if (url === 'api/nodes/reality-keypair' && opts && opts.method === 'POST') {
      const b = JSON.parse(opts.body || '{}');
      fpKeypairBodies.push(b);
      fpKeypairHeaders.push(opts.headers || {});
      if (b.private_key === 'PRIVMAN') return { ok: true, status: 200, json: async () => ({ private_key: 'PRIVMAN', public_key: 'PUBDERIVED' }) };
      return { ok: true, status: 200, json: async () => ({ private_key: 'PRIVNEW', public_key: 'PUBNEW' }) };
    }
    const r = await realFetchFp(url, opts);
    return { ok: true, status: 200, json: () => r.json() };
  };
  const fpKeypairBodies = [], fpKeypairHeaders = [];
  // Reality 字段 + 密钥对重新生成 / 手动推算
  el('#ncRealityPriv').value = ''; el('#ncRealityPub').value = '';
  await el('#ncRealityRegen').onclick();
  assert(el('#ncRealityPriv').value === 'PRIVNEW' && el('#ncRealityPub').value === 'PUBNEW', '重新生成按钮填入新密钥对');
  el('#ncRealityPriv').value = 'PRIVMAN'; await el('#ncRealityPriv').onchange();
  assert(el('#ncRealityPub').value === 'PUBDERIVED', '手填私钥自动推算公钥');
  assert(fpKeypairBodies.length === 2 && fpKeypairBodies[0].private_key === undefined && fpKeypairBodies[1].private_key === 'PRIVMAN',
    'Reality 私钥走 POST 请求体，不进 URL');
  assert(!fpKeypairHeaders.some(h => h['X-Fanout-Server']), 'Reality 密钥对请求固定发主面板本机');
  el('#ncRealityFP').value = 'chrome';
  el('#ncRealityShortIDs').value = 'a1b2c3d4,e5f60708';
  el('#ncRealityMaxDiff').value = '1m';
  el('#ncRemark').value = '我的节点';
  el('#ncListen').value = '0.0.0.0';
  el('#ncExternalHost').value = 'relay.example.com';
  el('#ncExternalPort').value = '8443';
  el('#ncSniff').checked = true;
  el('#ncBoundOutbound').value = 'direct';
  el('#ncTrafficGB').value = '10';
  el('#ncExpireDays').value = '30';
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.remark === '我的节点' && fpCreateBody.listen === '0.0.0.0' &&
    fpCreateBody.external_host === 'relay.example.com' && fpCreateBody.external_port === 8443,
    '自定义备注 / 监听地址 / 外部地址端口进提交体');
  assert(fpCreateBody && fpCreateBody.reality_fp === 'chrome' && fpCreateBody.reality_private_key === 'PRIVMAN' &&
    fpCreateBody.reality_short_ids === 'a1b2c3d4,e5f60708' && fpCreateBody.reality_max_time_diff === '1m',
    'Reality fp / 私钥 / 多 ShortID / max_time_diff 进提交体');
  assert(fpCreateBody && fpCreateBody.sniff === true && fpCreateBody.bound_outbound === 'direct' &&
    fpCreateBody.traffic_gb === 10 && fpCreateBody.expire_days === 30, '嗅探 / 绑定出站 / 流量上限 / 到期天数进提交体');
  // VLESS WS 明文：path / host / TFO / disable_sni 等不显示 TLS 时不进提交体
  el('#ncProto').value = 'vless'; ctx.updateComboProto();
  el('#ncTransport').value = 'ws'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'none'; ctx.updateComboFields();
  el('#ncPath').value = '/my-ws'; el('#ncHost').value = 'cdn.example.com'; el('#ncTFO').checked = true;
  el('#ncEnc').checked = false;
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.path === '/my-ws' && fpCreateBody.host === 'cdn.example.com' && fpCreateBody.tcp_fast_open === true,
    'WS path / host / tcp_fast_open 进提交体');
  assert(fpCreateBody && fpCreateBody.alpn === undefined && fpCreateBody.ech === undefined, '明文 WS 不提交 TLS 细项');
  // VLESS TCP TLS：ALPN / TLS 版本 / disable_sni / allow_insecure / ECH
  el('#ncTransport').value = 'tcp'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  el('#ncDomain').value = 'node.example.com'; ctx.syncNcSelfDomain();
  el('#ncALPN').value = 'h2,http/1.1'; el('#ncTLSMin').value = '1.2'; el('#ncTLSMax').value = '1.3';
  el('#ncDisableSNI').checked = true; el('#ncAllowInsecure').checked = true; el('#ncECH').checked = true;
  el('#ncPath').value = '/stale'; el('#ncTFO').checked = false;
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.alpn === 'h2,http/1.1' && fpCreateBody.tls_min === '1.2' &&
    fpCreateBody.tls_max === '1.3' && fpCreateBody.disable_sni === true && fpCreateBody.allow_insecure === true &&
    fpCreateBody.ech === true, 'TLS 细项 ALPN / 版本 / disable_sni / allow_insecure / ECH 进提交体');
  assert(fpCreateBody && fpCreateBody.path === undefined && fpCreateBody.reality_fp === undefined,
    'TCP TLS 不提交隐藏的传输/Reality 字段');
  // 选自签证书（自动生成）+ 已有域名提交：self_domain 进提交体，domain 为空
  el('#ncProto').value = 'tuic'; ctx.updateComboProto();
  el('#ncTransport').value = 'native'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  el('#ncDomain').value = ''; el('#ncSelfDomain').value = 'self.example.com'; ctx.syncNcSelfDomain();
  el('#ncSniff').checked = false; el('#ncBoundOutbound').value = ''; el('#ncTrafficGB').value = ''; el('#ncExpireDays').value = '';
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.domain === '' && fpCreateBody.self_domain === 'self.example.com',
    '选自签证书（自动生成）提交已有域名自签为 self_domain');
  el('#ncDomain').value = 'node.example.com'; ctx.syncNcSelfDomain();
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.domain === 'node.example.com' && fpCreateBody.self_domain === '',
    '选域名证书提交 domain，不带 self_domain');
  // WireGuard：限额网格藏起、不提交限额与隐藏的监听地址
  el('#ncProto').value = 'wireguard'; ctx.updateComboProto();
  assert(el('#ncQuotaGrid').hidden === true && el('#ncListenWrap').hidden === true && el('#ncDetailMore').hidden === true,
    'WireGuard 隐藏限额 / 监听地址 / 细项卡片');
  el('#ncTrafficGB').value = '5'; el('#ncExpireDays').value = '10'; el('#ncListen').value = '0.0.0.0';
  fpCreateBody = null;
  await el('#ncGo').onclick();
  assert(fpCreateBody && fpCreateBody.listen === '' && fpCreateBody.traffic_gb === undefined && fpCreateBody.expire_days === undefined,
    'WireGuard 不提交限额与隐藏的监听地址');
  // naive：TLS 细项写不进 naive 链接格式，界面隐藏（TFO 仍可调）
  el('#ncProto').value = 'naive'; ctx.updateComboProto();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  assert(el('#ncTLSOptions').hidden === true && el('#ncDetailMore').hidden === false && el('#ncTFOWrap').hidden === false,
    'NaiveProxy 不显示自定义 TLS 细项，只留传输细项');
  // xhttp-udp 是 UDP，不显示 tcp_fast_open
  el('#ncProto').value = 'vless'; ctx.updateComboProto();
  el('#ncTransport').value = 'xhttp-udp'; ctx.updateComboTransport();
  assert(el('#ncTFOWrap').hidden === true && el('#ncTLSOptions').hidden === true, 'XHTTP (UDP) 不显示 tcp_fast_open / TLS 细项');
  ctx.fetch = realFetchFp;
  ctx.nodesState = savedNodesStateFp;
  Object.assign(ctx.srvData, savedSrvDataFp);
}

// ---- v1.7.67：非 WG 整节点 inbound_tags / 单用户到期与限额 ----
{
  // 规则编辑弹窗列出所有可用入站，已有非 WG inbound_tags 保留勾选
  vm.runInContext(`view = {
    exits: [{host: 'jp.example.com', label: '日本', status: 'up'}],
    inbounds: [
      {tag: 'vless-ws-1', protocol: 'vless', port: 23457, users: ['alice']},
      {tag: 'wireguard-1', protocol: 'wireguard', port: 51820, users: []},
    ],
    rules: [
      {id: 1, name: 'WG 走日本', enabled: true, active: true, all: true, users: [], inbound_tags: ['wireguard-1'], missing_inbound_tags: [], exit: 'jp.example.com', exit_host: 'jp.example.com', exit_label: '日本', exit_state: 'up'},
      {id: 2, name: 'VLESS 整节点', enabled: true, active: true, all: false, domains: ['example.com'], users: [], inbound_tags: ['vless-ws-1'], missing_inbound_tags: [], exit: 'jp.example.com', exit_host: 'jp.example.com', exit_label: '日本', exit_state: 'up'},
    ],
    outbounds: [], rule_sets: [], public_ip: '5.6.7.8',
  }; renderRules();`, ctx);
  assert(ctx.document.querySelector('#rules').innerHTML.includes('vless-ws-1'), '规则列表显示非 WG 整节点芯片');
  ctx.openRule(2);
  assert(!el('#rwgwrap').hidden && el('#rwg').innerHTML.includes('value="vless-ws-1"') &&
    el('#rwg').innerHTML.includes('value="wireguard-1"'), '规则编辑器列出全部入站（含非 WG）');
  assert(el('#rwg').innerHTML.includes('value="vless-ws-1" checked'), '非 WG inbound_tags 保持勾选');
  ctx.closeModal('rulebox');

  // Snell / SS 单用户主用户：弹窗禁用限速/流量/IP，保留到期日期编辑
  vm.runInContext(`users = {users: [
    {name: 'snell-user1', inbounds: ['snell-1'], single_user: true, total: 0, period_total: 0, rules: 0},
  ], traffic_ready: true, speed_ready: true}; curUser = 'snell-user1'; renderUsers(); fillUser();`, ctx);
  assert(el('#users').innerHTML.includes('Snell / SS 单用户不支持'), '用户列表标注单用户不支持限速/流量');
  assert(el('#uspeed').disabled && el('#ulimit').disabled && el('#uiplimit').disabled && el('#uspeedsave').disabled && el('#utrafsave').disabled,
    '单用户弹窗禁用限速/流量/IP 输入');
  assert(!el('#uexpsave').disabled && !el('#uexpire').disabled && el('#uspeedcur').textContent.includes('已禁用') &&
    el('#uspeedcur').textContent.includes('到期时间'), '单用户弹窗保留到期日期编辑并说明');
  await ctx.openUser('snell-user1');
  el('#uexpire').value = '2027-03-01';

  const ssSingleNode = {file: 'shadowsocks-1.json', kind: 'shadowsocks', number: 1, tag: 'shadowsocks-1', protocol: 'shadowsocks', method: 'none', port: 24441, listen: '::', users: [{name: 'shadowsocks-user1', password: 'pw'}], port_ok: {tcp: true, udp: false}, cdn_domains: [], quick: false};
  const ssSheet = ctx.nodeSheetHTML(ssSingleNode, '{}');
  assert(ssSheet.includes('data-ulimit="shadowsocks-user1"') && ssSheet.includes('到期/限额'),
    'SS 单用户节点详情保留到期入口');
  const snellNode = {file: 'snell-1.json', kind: 'snell', number: 1, tag: 'snell-1', protocol: 'snell', port: 24442, listen: '::', users: [{name: 'snell-user1', password: 'psk'}], port_ok: {tcp: true, udp: false}, cdn_domains: [], quick: false};
  const snellSheet = ctx.nodeSheetHTML(snellNode, '{}');
  assert(snellSheet.includes('data-ulimit="snell-user1"') && snellSheet.includes('到期/限额'),
    'Snell 节点详情提供主用户到期入口');

  // 创建节点：Snell / SS 单用户隐藏流量上限字段，保留到期天数
  const realFetchQuota = ctx.fetch;
  ctx.fetch = async (url, opt) => {
    if (url === 'api/nodes/create' && opt && opt.body) {
      fpQuotaBody = JSON.parse(opt.body);
      return {ok: true, status: 200, json: async () => ({node: {file: 'snell-2.json', tag: 'snell-2', links: []}})};
    }
    if (url === 'api/nodes') {
      return {ok: true, status: 200, json: async () => ({
        nodes: [], kinds: [], reality_sites: ['www.iij.ad.jp'], cert_domains: [], quick: [],
        public_ip: '203.0.113.9', vision_enc: false, combos: ctx.nodesState.combos || [],
        self_shared: ctx.nodesState.self_shared, self_certs: ctx.nodesState.self_certs || [],
        outbound_options: ctx.nodesState.outbound_options || [],
      })};
    }
    return {ok: true, status: 200, json: async () => ({error: 'no'})};
  };
  let fpQuotaBody = null;
  el('#ncProto').value = 'snell'; el('#ncTransport').value = 'native'; el('#ncSecurity').value = 'default';
  ctx.updateComboProto();
  assert(el('#ncTrafficWrap').hidden === true && el('#ncQuotaGrid').hidden === false && el('#ncExpireDays').hidden !== true,
    'Snell 创建节点隐藏流量上限、保留到期天数');
  el('#ncTrafficGB').value = '9'; el('#ncExpireDays').value = '7';
  fpQuotaBody = null;
  await el('#ncGo').onclick();
  assert(fpQuotaBody && fpQuotaBody.traffic_gb === undefined && fpQuotaBody.expire_days === 7,
    'Snell 提交体不含流量上限但含到期天数');
  ctx.fetch = realFetchQuota;
}

// ---- 删掉出口任务进度卡片 #jobs + 出口删除按连接状态区分是否确认 ----
{
  const webGoJobs = fs.readFileSync('web.go', 'utf8');
  const appSrcJobs = fs.readFileSync('web/app.js', 'utf8');
  const appCssJobs = fs.readFileSync('web/app.css', 'utf8');
  const adminCssJobs = fs.readFileSync('web/admin.css', 'utf8');
  assert(!webGoJobs.includes('id="jobs"') && !webGoJobs.includes('class="jobs"'), '页面不再包含 #jobs 出口任务进度卡片');
  assert(!appSrcJobs.includes('renderJobs') && !appSrcJobs.includes('/api/jobs') && !appSrcJobs.includes('data-job'),
    'app.js 不再渲染/轮询/点击处理 #jobs 任务卡片');
  assert(!/\.jobs\{/.test(appCssJobs) && !/\.job\{/.test(appCssJobs) && !/\.steps\{/.test(appCssJobs) && !/\.step\{/.test(appCssJobs) &&
    !/\.jobs\{/.test(adminCssJobs) && !/\.job\{/.test(adminCssJobs), 'app.css / admin.css 无 #jobs 专用冗余样式');
  assert(appSrcJobs.includes('/api/provision'), '新建出口仍调用 /api/provision');

  const realFetchStop = ctx.fetch;
  const realConfirmStop = ctx.confirmBox;
  const stopReqs = [];
  const emptyExitsView = {exits: [], rules: [], inbounds: [], panel: '', backend: '', public_ip: ''};
  ctx.fetch = async (url, opts) => {
    const u = String(url);
    if (u.startsWith('api/stop')) {
      stopReqs.push(u);
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    if (u === 'api/exits') return {ok: true, status: 200, json: async () => emptyExitsView};
    if (u === 'api/users') return {ok: true, status: 200, json: async () => ({users: [], traffic_ready: true, speed_ready: true})};
    return {ok: true, status: 200, json: async () => ({})};
  };
  const setExitsView = exits => vm.runInContext('view = ' + JSON.stringify(Object.assign({}, emptyExitsView, {exits})) + '; viewStale = false;', ctx);
  const stopBtn = slot => {
    const b = {dataset: {stop: String(slot)}, disabled: false};
    b.closest = sel => sel === '[data-stop]' ? b : sel === '#list' ? {} : null;
    return b;
  };
  let confirmCalls = [];

  // 已连通出口：先弹 compact 确认框；取消不发 /api/stop、不禁用按钮
  setExitsView([{slot: 1, status: 'up', label: '🇯🇵 日本', host: 'jp.example.com'}]);
  confirmCalls = [];
  stopReqs.length = 0;
  ctx.confirmBox = async (text, compact) => { confirmCalls.push({text, compact}); return false; };
  const bUpCancel = stopBtn(1);
  await fireClick(bUpCancel);
  await flush(10);
  assert(confirmCalls.length === 1 && confirmCalls[0].compact === true,
    '已连通（up）出口点停止先弹 compact 确认框');
  assert(confirmCalls[0].text.includes('确定删除已连通的出口') && confirmCalls[0].text.includes('🇯🇵 日本'),
    '已连通出口确认框文案带出口标识');
  assert(stopReqs.length === 0 && bUpCancel.disabled === false, '确认框点取消不发 /api/stop，按钮不禁用');

  // 已连通出口：点确定后禁用按钮并发 /api/stop
  setExitsView([{slot: 3, status: 'up', ip: '5.6.7.8', label: '🇺🇸 美国', host: 'us.example.com'}]);
  confirmCalls = [];
  stopReqs.length = 0;
  ctx.confirmBox = async (text, compact) => { confirmCalls.push({text, compact}); return true; };
  const bUpOk = stopBtn(3);
  await fireClick(bUpOk);
  await flush(10);
  assert(confirmCalls.length === 1 && confirmCalls[0].text.includes('5.6.7.8'), '已连通出口确认框优先显示出口 IP');
  assert(stopReqs.length === 1 && stopReqs[0] === 'api/stop?slot=3' && bUpOk.disabled === true,
    '已连通出口确认后禁用按钮并发 /api/stop');

  // 未连通（starting / failed / stopped）：不弹确认框，直接发 /api/stop
  for (const st of ['starting', 'failed', 'stopped']) {
    setExitsView([{slot: 2, status: st, label: '🇺🇸 美国', host: 'us.example.com'}]);
    confirmCalls = [];
    stopReqs.length = 0;
    ctx.confirmBox = async (text, compact) => { confirmCalls.push({text, compact}); return false; };
    const b = stopBtn(2);
    await fireClick(b);
    await flush(10);
    assert(confirmCalls.length === 0, st + ' 状态的出口点停止不弹确认框');
    assert(stopReqs.length === 1 && stopReqs[0] === 'api/stop?slot=2' && b.disabled === true,
      st + ' 状态的出口直接禁用按钮并发 /api/stop');
  }

  // 找不到对应出口（view.exits 里已没有该 slot）：同样不弹确认框，直接发 /api/stop
  setExitsView([]);
  confirmCalls = [];
  stopReqs.length = 0;
  ctx.confirmBox = async (text, compact) => { confirmCalls.push({text, compact}); return false; };
  const bGone = stopBtn(9);
  await fireClick(bGone);
  await flush(10);
  assert(confirmCalls.length === 0 && stopReqs.length === 1 && stopReqs[0] === 'api/stop?slot=9',
    '找不到出口记录时点停止不弹确认框，直接发 /api/stop');

  ctx.fetch = realFetchStop;
  ctx.confirmBox = realConfirmStop;
}

// ---- 节点连接限制入口（普通节点设备行右边 / 临时隧道下面三按钮行）+ 三个弹窗 ----
{
  const wsNode2 = { file: 'vless-ws-2.json', kind: 'vless-ws', number: 2, tag: 'vless-ws-2', protocol: 'vless',
    port: 24443, users: [{ name: 'u1', uuid: 'x' }], tls: true, port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: false, links: [], allowed_provinces: ['广东', '浙江'] };
  const sh = ctx.nodeSheetHTML(wsNode2, '{}');
  const m = sh.match(/<div class="nact3">([\s\S]*?)<\/div>/);
  assert(!!m && !sh.includes('nact2'), '普通节点弹窗也是 nact3 三按钮容器（不再有 nact2）');
  const btnLabels = m ? [...m[1].matchAll(/<button[^>]*>([^<]+)<\/button>/g)].map(x => x[1]) : [];
  assert(btnLabels.length === 3 && btnLabels.join('|') === '修改端口|端口管理|连接限制',
    '普通节点下面一行固定三按钮：修改端口 / 端口管理 / 连接限制');
  assert(m && !m[1].includes('端口放行'), '中间按钮不叫「端口放行」，已改叫「端口管理」');
  assert(sh.includes('id="nPortOpen"') && sh.includes('id="nFwOpen"') && sh.includes('id="nProvOpen"'), '三个按钮 id 齐全');
  {
    const mRow = sh.match(/<div class="rowbtn iplimitrow"[^>]*>([\s\S]*?)<\/div>/);
    assert(!!mRow && mRow[1].indexOf('id="nIPLimit"') < mRow[1].indexOf('id="nIPLimitSave"') &&
      !mRow[1].includes('nProvOpen') && (sh.match(/id="nProvOpen"/g) || []).length === 1,
      '普通节点连接限制不在设备连接数量行，全卡只有一个');
    // 被禁用（存量/无存量）两种设备行同样不带连接限制
    for (const extra of [{ ip_limit_block: 'x', ip_limit: 2 }, { ip_limit_block: 'x' }]) {
      const s2 = ctx.nodeSheetHTML(Object.assign({}, wsNode2, extra), '{}');
      const m2 = s2.match(/<div class="nact3">([\s\S]*?)<\/div>/);
      assert((s2.match(/id="nProvOpen"/g) || []).length === 1 && !!m2 && m2[1].includes('id="nProvOpen"'),
        '设备行禁用时连接限制仍只在三按钮行、只有一个');
    }
  }
  assert(sh.includes('连接限制：仅允许 ' + '广东、浙江'), '启用连接限制时弹窗显示省份摘要');
  const shNoProv = ctx.nodeSheetHTML(Object.assign({}, wsNode2, { allowed_provinces: [] }), '{}');
  assert(!shNoProv.includes('连接限制：仅允许'), '未启用连接限制时不显示省份摘要');

  // 三个弹窗锚点（web.go）
  const webGoProv = fs.readFileSync('web.go', 'utf8');
  for (const id of ['nodeport', 'nodefw', 'nodeprov']) assert(webGoProv.includes('id="' + id + '"'), 'web.go 有弹窗 #' + id);
  assert(webGoProv.includes('id="nfwtitle">端口管理<'), '端口管理弹窗标题是「端口管理」');
  assert(webGoProv.includes('id="nodeporttitle">修改端口<') && webGoProv.includes('id="nodeprovtitle">连接限制<'),
    '修改端口 / 连接限制弹窗标题正确');

  // CSS：三按钮严格一行三等分不换行（grid 3 列 + nowrap + 窄屏适配）
  const cssProv = fs.readFileSync('web/admin.css', 'utf8');
  assert(cssProv.includes('.nact3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));grid-auto-flow:column;gap:8px;width:100%}') &&
    !cssProv.includes('.nact2'), '三按钮 grid 三等分一行，不再有 nact2');
  assert(/\.nact3>button\{[\s\S]*?min-width:0;[\s\S]*?white-space:nowrap/.test(cssProv), '按钮 min-width:0 + nowrap 不换行不溢出');
  assert(cssProv.includes('.iplimitrow{flex-wrap:nowrap}') && cssProv.includes('.iplimitrow>input{flex:1;min-width:0}'),
    '设备连接数量行 nowrap，输入框可收缩');
  assert(/@media \(max-width:380px\)\{[\s\S]*?\.nact3,\.nextrow,\.iplimitrow\{gap:6px\}/.test(cssProv),
    '窄屏（≤380px）收紧间距防溢出');

  // 卡片短角标：单省 / 多省
  assert(ctx.nodeBadges(Object.assign({}, wsNode2, { allowed_provinces: ['广东'] })).includes('仅 广东'), '单省角标：仅 广东');
  assert(ctx.nodeBadges(wsNode2).includes('仅 广东等2省'), '多省角标：仅 广东等2省');

  // 修改端口弹窗
  const portHtml = ctx.nodePortBoxHTML(wsNode2);
  assert(portHtml.includes('id="nPortNew"') && portHtml.includes('value="24443"'), '修改端口弹窗回显当前端口');

  // 端口管理弹窗（复用 /api/firewall 表单）
  const fwData = { available: true, cdn: { ready: true, total: 10 },
    allowed: [{ port: 24443, tcp: true, udp: true, tcp_ip: { mode: 'cdn', detail: 'Cloudflare' }, udp_ip: { mode: 'cdn', detail: 'Cloudflare' } }] };
  const fwHtml = ctx.nodeFwBoxHTML(wsNode2, fwData);
  assert(fwHtml.includes('id="nfwProto"') && fwHtml.includes('id="nfwIPMode"') && fwHtml.includes('id="nfwIPs"'), '端口管理弹窗复用防火墙放行表单');
  assert(fwHtml.includes('TCP 已放行') && fwHtml.includes('UDP 已放行') && fwHtml.includes('仅 CDN'), '端口管理显示放行状态与 CDN 限制');
  assert(fwHtml.includes('nfwCloseBoth') && fwHtml.includes('nfwCloseTCP') && fwHtml.includes('nfwCloseUDP'), '端口管理提供关闭放行按钮');
  const fwHtml2 = ctx.nodeFwBoxHTML(wsNode2, { available: true, allowed: [] });
  assert(fwHtml2.includes('还没放行'), '未放行端口给出提示');
  // 打开弹窗：GET /api/firewall
  const savedFwResp = responses['api/firewall'];
  responses['api/firewall'] = { firewall: fwData };
  await ctx.openNodeFwBox(wsNode2);
  assert(el('#nfwtitle').textContent === '端口管理 · 24443' && el('#nfwbody').innerHTML.includes('id="nfwProto"'), 'openNodeFwBox 读 /api/firewall 并渲染端口管理');
  assert(el('#nodefw').classList.contains('open'), '端口管理弹窗打开');
  responses['api/firewall'] = savedFwResp;
  assert(adminJs.includes("postJSON('/api/firewall', {action: 'allow', port") && adminJs.includes("postJSON('/api/firewall', {action: 'close', port"),
    '端口管理放行/关闭走 /api/firewall');

  // 连接限制弹窗：34 省紧凑多选、清空/保存/更新离线库、库状态
  const provHtml = ctx.nodeProvBoxHTML(wsNode2, ['广东', '浙江'], { loaded: true, count: 34861, foreign_count: 9451, count_v6: 13676, foreign_count_v6: 5725, updated_at: '2026-12-24T22:00:00+08:00' });
  const chipCount = (provHtml.match(/data-prov="/g) || []).length;
  assert(chipCount === 34 && provHtml.includes('>广东<') && provHtml.includes('>台湾<') && provHtml.includes('>香港<'), '34 个省级行政区多选按钮');
  assert(provHtml.includes('pchip on') && provHtml.includes('id="nProvDBRefresh"') && provHtml.includes('更新离线库'), '回显已选省份 + 更新离线库按钮');
  assert(provHtml.includes('离线分省库已加载：IPv4 34861 段') && provHtml.includes('含境外 9451 段') &&
    provHtml.includes('/ IPv6 13676 段') && provHtml.includes('含境外 5725 段') && provHtml.includes('2026-12-24 22:00'),
    '显示离线库状态（IPv4/IPv6 段数、境外段数与更新时间）');
  assert(!provHtml.includes('新内核连接时直接拒绝境外与非允许省份') &&
    !provHtml.includes('未命中的新段由在线接口复核') && !provHtml.includes('FANOUT_PROVINCE_ALLOW_HTTP_IPAPI'),
    '连接限制弹窗长提示已删除');
  assert(provHtml.includes('id="nProvOfflineOnly"') && provHtml.includes('id="nProvOfficialOnly"'),
    '连接限制弹窗有纯离线 / 仅官方源两个开关');
  assert(provHtml.includes('节点层真实 IP 还原') && provHtml.includes('CF-Connecting-IP') &&
    provHtml.includes('AWS CloudFront') && provHtml.includes('Gcore'),
    '节点连接限制写明内核单头模式仅支持 Cloudflare，AWS CloudFront / Gcore 节点层暂不支持');
  assert(provHtml.includes('单头模式') && provHtml.includes('更新 sing-box 内核后生效'),
    '未升级内核时提示需在系统页更新 sing-box 内核后生效');
  const provRules = ctx.nodeProvBoxHTML(Object.assign({}, wsNode2, { trusted_rules: true }), [], { loaded: true });
  assert(provRules.includes('已支持三家 CDN') && provRules.includes('CloudFront-Viewer-Address') &&
    provRules.includes('Gcore 默认用 X-Forwarded-For 最右非边缘') && provRules.includes('不采信 X-Real-IP') &&
    provRules.includes('回退 X-Forwarded-For 最右') && !provRules.includes('单头模式'),
    '内核支持 trusted_source_rules 时节点弹窗显示已支持三家 CDN（Gcore 默认 XFF）');
  assert(!provHtml.includes('id="nProvOfflineOnly" checked') && !provHtml.includes('id="nProvOfficialOnly" checked'),
    '两个开关默认关闭');
  const provToggles = ctx.nodeProvBoxHTML(wsNode2, ['广东'], { loaded: true }, { offline_only: true, official_sources_only: true });
  assert(provToggles.includes('id="nProvOfflineOnly" checked') && provToggles.includes('id="nProvOfficialOnly" checked'),
    '两个开关开启时回显勾选');
  assert(provToggles.includes('纯离线模式') && provToggles.includes('仅官方 GitHub 源'), '两个开关文案清晰');
  const provSrc = ctx.nodeProvBoxHTML(wsNode2, ['广东'], { loaded: true, count: 10, source_v4: 'raw.githubusercontent.com', source_v6: 'github.com' });
  assert(provSrc.includes('来源 raw.githubusercontent.com / github.com'), '显示 source_v4 / source_v6 来源');
  assert(!provHtml.includes('建议先更新面板到最新版') && !provHtml.includes('两个开关都是全局设置'),
    '连接限制弹窗两段提示文字已删除（开关保留）');
  assert(adminJs.includes("postJSON('/api/nodes/provinces/settings'"), '开关保存走 /api/nodes/provinces/settings');
  const provNoV6 = ctx.nodeProvBoxHTML(wsNode2, ['广东'], { loaded: true, count: 34861, foreign_count: 9451, updated_at: '2026-12-24T22:00:00+08:00' });
  assert(provNoV6.includes('/ IPv6 0 段'), '旧 FCPDB2 无 IPv6 表时显示 IPv6 0 段');
  const provWarn = ctx.nodeProvBoxHTML(wsNode2, ['广东'], { loaded: true, count: 34861, foreign_count: 9451, count_v6: 13676, foreign_count_v6: 5725, warning: 'IPv6 更新失败，沿用旧 IPv6 段表', updated_at: '2026-12-24T22:00:00+08:00' });
  assert(provWarn.includes('IPv6 更新失败，沿用旧 IPv6 段表'), 'IPv6 部分更新 warning 显示');
  const provEmpty = ctx.nodeProvBoxHTML(wsNode2, [], { loaded: false });
  assert(provEmpty.includes('离线分省库未下载'), '离线库未下载时给出提示');
  const provBlocked = ctx.nodeProvBoxHTML(Object.assign({}, wsNode2, { province_limit_block: 'WireGuard 不支持' }), [], {});
  assert(provBlocked.includes('WireGuard 不支持') && provBlocked.includes('data-prov="广东" disabled'), '被拦节点省份按钮禁用并说明');
  ctx.openNodeProvBox(wsNode2);
  assert(el('#nodeprovtitle').textContent === '连接限制 · vless-ws-2', '连接限制弹窗标题');
  assert(el('#nodeprovbody').innerHTML.includes('已选 2 个'), '连接限制弹窗回显已选数量');
  // 被拦节点：不能新开，保存按钮禁用
  ctx.openNodeProvBox(Object.assign({}, wsNode2, { allowed_provinces: [], province_limit_block: '不支持' }));
  assert(el('#nProvSave').disabled === true, '被拦节点保存按钮禁用');
  assert(adminJs.includes("postJSON('/api/nodes/provinces', {file: cur.file, provinces: list})") &&
    adminJs.includes("postJSON('/api/nodes/provinces/refresh', {})"), '保存/更新离线库接口路径正确');
  assert(webGoProv.includes('id="nProvClear"') && webGoProv.includes('id="nProvSave"'), '连接限制弹窗底栏有清空/保存');
  ctx.closeModal('nodeprov');
}

// ---- 连接限制保存离线库口径：无库才先更新、有库直接保存；新建 cf 隧道弹窗输端口 ----
{
  const wsNode3 = { file: 'vless-ws-3.json', kind: 'vless-ws', number: 3, tag: 'vless-ws-3', protocol: 'vless',
    port: 24444, users: [{ name: 'u1', uuid: 'x' }], tls: true, port_ok: { tcp: true, udp: false },
    cdn_domains: [], quick: false, links: [], allowed_provinces: [] };
  const order = [];
  const realFetchProv = ctx.fetch;
  // refreshMode：ok | fail_nodb（失败且本地无库）| fail_local（失败但本地已有库）| busy_once（先忙后成功）| busy_always
  let refreshMode = 'ok';
  let busyLeft = 0;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nodes/provinces/refresh') {
      order.push('refresh');
      let body;
      if (refreshMode === 'fail_nodb') body = { error: '下载失败', province_db: { loaded: false } };
      else if (refreshMode === 'fail_local') body = { error: '下载失败', province_db: { loaded: true, count: 1 } };
      else if ((refreshMode === 'busy_once' && busyLeft-- > 0) || refreshMode === 'busy_always')
        body = { error: '离线分省库正在更新中，请稍候', busy: true, province_db: { loaded: true, count: 1, refreshing: true } };
      else body = { ok: true, province_db: { loaded: true, count: 1 }, province_settings: { offline_only: false, official_sources_only: false } };
      return { ok: true, status: 200, json: async () => body };
    }
    if (url === 'api/nodes/provinces') {
      order.push('save');
      return { ok: true, status: 200, json: async () => ({ ok: true, province_db: { loaded: true, count: 1 } }) };
    }
    return realFetchProv(url, opts);
  };
  ctx.openNodeProvBox(wsNode3);
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['refresh', 'save']), '无离线库时保存前先更新、成功再保存');
  // 更新失败且本地一点离线库都没有：不发保存请求，弹窗保持打开
  order.length = 0;
  refreshMode = 'fail_nodb';
  ctx.openNodeProvBox(Object.assign({}, wsNode3, { province_db: { loaded: false } }));
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['refresh']), '离线库更新失败且本地无库时不保存连接限制');
  assert(el('#nodeprov').classList.contains('open'), '更新失败后连接限制弹窗保持打开');
  assert(el('#toast').textContent.includes('本地也没有离线库，未保存'), '本地无库时明确提示未保存');
  // 服务器已有离线库：直接保存，不再先更新（下载源坏了也不受影响）
  order.length = 0;
  refreshMode = 'fail_local';
  ctx.openNodeProvBox(Object.assign({}, wsNode3, { province_db: { loaded: true, count: 1 } }));
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['save']), '已有离线库直接保存不先更新');
  assert(el('#toast').textContent.includes('连接限制已保存') && !el('#toast').textContent.includes('离线库'), '有库直接保存无离线库警告');
  // 后台正在更新（busy）：稍等重试，更新完再保存
  order.length = 0;
  refreshMode = 'busy_once'; busyLeft = 1;
  ctx.openNodeProvBox(Object.assign({}, wsNode3, { province_db: { loaded: false } }));
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['refresh', 'refresh', 'save']), '离线库正在更新中时稍等重试再保存');
  // 一直忙但本地已有库：不走更新，直接保存不卡死
  order.length = 0;
  refreshMode = 'busy_always';
  ctx.openNodeProvBox(Object.assign({}, wsNode3, { province_db: { loaded: true, count: 1 } }));
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['save']), '已有离线库时不等待更新直接保存');
  // 清空 / 关闭限制：不更新离线库，直接保存（GitHub 不通也能关）
  order.length = 0;
  refreshMode = 'fail_nodb';
  ctx.openNodeProvBox(Object.assign({}, wsNode3, { allowed_provinces: ['广东'], province_db: { loaded: false } }));
  el('#nProvClear').onclick();
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  assert(JSON.stringify(order) === JSON.stringify(['save']), '清空关闭连接限制跳过更新离线库直接保存');
  assert(el('#toast').textContent.includes('连接限制已关闭'), '关闭限制提示已关闭');
  ctx.fetch = realFetchProv;
  ctx.closeModal('nodeprov');

  // 新建 cf 隧道：先弹窗，留空默认 8101，填端口带所填，非法不发请求
  const createBodies = [];
  const realFetchQuick = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nodes/create' && opts && opts.body) createBodies.push(JSON.parse(opts.body));
    return realFetchQuick(url, opts);
  };
  responses['api/nodes/create'] = { ok: true, node: { file: 'vmess-ws-9.json' } };
  el('#quickNew').onclick();
  assert(el('#quicknewbox').classList.contains('open'), '点新建 cf 隧道先弹窗口');
  el('#quickNewPort').value = '';
  await el('#quickNewGo').onclick({ currentTarget: el('#quickNewGo') });
  assert(createBodies.length === 1 && createBodies[0].kind === 'cf-quick' && createBodies[0].port === 8101,
    '新建隧道端口留空提交带默认 8101');
  el('#quickNew').onclick();
  el('#quickNewPort').value = '8202';
  await el('#quickNewGo').onclick({ currentTarget: el('#quickNewGo') });
  assert(createBodies.length === 2 && createBodies[1].port === 8202, '新建隧道填端口时带所填端口');
  el('#quickNew').onclick();
  el('#quickNewPort').value = '70000';
  await el('#quickNewGo').onclick({ currentTarget: el('#quickNewGo') });
  assert(createBodies.length === 2 && el('#quicknewbox').classList.contains('open') &&
    el('#quickNewErr').textContent.includes('1-65535'), '非法端口弹窗内报错且不发创建请求');
  // 后端冲突报错显示在弹窗内、不关弹窗
  responses['api/nodes/create'] = { error: '端口 8101 已被入站 vmess-ws-1 占用，换一个端口' };
  el('#quickNewPort').value = '';
  await el('#quickNewGo').onclick({ currentTarget: el('#quickNewGo') });
  assert(el('#quicknewbox').classList.contains('open') && el('#quickNewErr').textContent.includes('已被入站'),
    '端口冲突时弹窗内明确报错');
  ctx.fetch = realFetchQuick;
  ctx.closeModal('quicknewbox');
  const webGoQuick = fs.readFileSync('web.go', 'utf8');
  assert(webGoQuick.includes('id="quicknewbox"') && webGoQuick.includes('id="quickNewPort"') &&
    webGoQuick.indexOf('id="quickNewPort"') < webGoQuick.indexOf('id="quickNewGo"'),
    '新建隧道弹窗端口输入在创建按钮之前');
}

// ---- 已放行端口「管理 #fwmanage」→ 端口级连接地区限制（nftables，按端口统一生效）----
{
  const fwRisk = '这是面板/网页服务端口：设错省份可能导致管理页面或站点打不开，请先确认自己所在省份再保存';
  // 前面终端复制用例把 body.appendChild 换成了空实现；这里恢复回去好验弹窗叠层。
  ctx.document.body.appendChild = function(c){ this.children.push(c); };
  ctx.sysState = ctx.sysState || {};
  ctx.sysState.firewall = { allowed: [
    { port: 443, tcp: true, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'nginx / sing-box',
      allowed_provinces: ['广东', '北京'], risk_hint: fwRisk },
    { port: 8443, tcp: true, udp: false, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, process: 'nginx',
      allowed_provinces: [] },
  ], cdn: {} };
  ctx.openFwManage(443);
  const fwHtml = el('#fwmbody').innerHTML;
  assert(fwHtml.includes('<h3>连接地区限制</h3>'), '#fwmanage 有「连接地区限制」区块');
  assert(fwHtml.indexOf('<h3>连接地区限制</h3>') > fwHtml.indexOf('id="fwmSave"'), '「连接地区限制」在「保存 IP 限制」下方');
  // 组合开关在保存按钮同行靠右（spacer 撑开），默认开启（两个都满足）
  assert(fwHtml.includes('id="fwmSave">保存 IP 限制</button><span class="spacer"></span><label class="chk"><input type="checkbox" id="fwmBoth" checked> 两个都满足</label>'),
    '「两个都满足」开关在保存按钮同行靠右且默认开启');
  // 或模式回显：limit_or 时开关关闭、状态文案标明或模式
  ctx.sysState.firewall.allowed[0].limit_or = true;
  ctx.openFwManage(443);
  const fwHtmlOr = el('#fwmbody').innerHTML;
  assert(fwHtmlOr.includes('id="fwmBoth"> 两个都满足') && !fwHtmlOr.includes('id="fwmBoth" checked'),
    '或模式开关回显关闭');
  assert(fwHtmlOr.includes('或模式：IP 来源或地区满足一个就放行'), '或模式状态文案标明满足一个放行');
  ctx.sysState.firewall.allowed[0].limit_or = false;
  ctx.openFwManage(443);
  // 拨开关立即发 setcombine（both=false 切或）
  responses['api/firewall'] = { ok: true, limit_or: true, firewall: ctx.sysState.firewall };
  const bothBox = el('#fwmBoth');
  bothBox.checked = false;
  await bothBox.onchange({ currentTarget: bothBox });
  assert(ctx.sysState.firewall.allowed[0].limit_or === true, '拨开关后本地状态更新为或模式');
  ctx.sysState.firewall.allowed[0].limit_or = false;
  ctx.openFwManage(443);
  // v1.10.0：同时启用特定 IP 与地区限制 → 「两个都满足」未勾选且禁用 + 简短提示
  const savedTcpIP0 = ctx.sysState.firewall.allowed[0].tcp_ip;
  ctx.sysState.firewall.allowed[0].tcp_ip = { mode: 'custom', detail: '1.2.3.4' };
  ctx.sysState.firewall.allowed[0].limit_or = false;
  ctx.openFwManage(443);
  const fwHtmlLocked = el('#fwmbody').innerHTML;
  assert(fwHtmlLocked.includes('id="fwmBoth" disabled> 两个都满足') && !fwHtmlLocked.includes('id="fwmBoth" checked'),
    '双开时「两个都满足」显示未勾选且禁用');
  assert(fwHtmlLocked.includes('id="fwmBothHint"') && fwHtmlLocked.includes('同时启用特定 IP 与地区限制时不可用，当前为满足其一放行'),
    '双开时开关旁有简短提示');
  // 只开特定 IP（无地区限制）保持原有行为：可勾选、可切换
  ctx.sysState.firewall.allowed[0].allowed_provinces = [];
  ctx.openFwManage(443);
  const fwHtmlCustomOnly = el('#fwmbody').innerHTML;
  assert(fwHtmlCustomOnly.includes('id="fwmBoth" checked> 两个都满足') && !fwHtmlCustomOnly.includes('id="fwmBoth" disabled'),
    '只开特定 IP 时开关保持原有可勾选行为');
  // 恢复 443 原状态
  ctx.sysState.firewall.allowed[0].allowed_provinces = ['广东', '北京'];
  ctx.sysState.firewall.allowed[0].tcp_ip = savedTcpIP0;
  // 地区限制保存返回后同步开关（syncFwBothSwitch）：任一协议特定 IP + 地区 = 禁用未勾选
  ctx.sysState.firewall.allowed[1].tcp_ip = { mode: 'custom', detail: '1.2.3.4' };
  ctx.sysState.firewall.allowed[1].allowed_provinces = ['广东'];
  ctx.sysState.firewall.allowed[1].limit_or = false;
  el('#fwmBoth').checked = true;
  el('#fwmBoth').disabled = false;
  ctx.syncFwBothSwitch(8443);
  assert(el('#fwmBoth').disabled === true && el('#fwmBoth').checked === false &&
    el('#fwmBothHint').hidden === false && el('#fwmBothHint').textContent.includes('满足其一放行'),
    '双开（含 UDP 特定 IP）时同步开关为禁用未勾选并显示提示');
  ctx.sysState.firewall.allowed[1].allowed_provinces = [];
  ctx.sysState.firewall.allowed[1].limit_or = true;
  ctx.syncFwBothSwitch(8443);
  assert(el('#fwmBoth').disabled === false && el('#fwmBoth').checked === false && el('#fwmBothHint').hidden === true,
    '只开一项时开关恢复可勾选并回显或模式');
  ctx.sysState.firewall.allowed[1].tcp_ip = { mode: 'none', detail: '' };
  ctx.sysState.firewall.allowed[1].limit_or = false;
  ctx.openFwManage(443);
  assert(fwHtml.includes('id="fwmProvStatus"') && fwHtml.includes('仅允许 广东、北京 的中国 IP 连接'), '#fwmanage 回显端口地区限制状态');
  assert(fwHtml.includes('id="fwmProvOpen"') && (fwHtml.match(/id="fwmProvOpen"/g) || []).length === 1, '只有一个统一入口按钮（不按节点拆行）');
  assert(!fwHtml.includes('data-provopen') && (fwHtml.match(/id="fwmProvSec"/g) || []).length === 1, '不按节点列多行，只有一个连接地区限制区块');
  // 判定修正两行（v1.10.17）：第一行当前连接 IP 输入框占满，
  // 第二行地区 + 修正IP + 日志；已修正记录只在日志弹窗里，不内嵌。
  assert(fwHtml.includes('class="drow provovbox"><div class="provovline"><span class="provovlabel">当前连接IP:</span><input id="fwmProvOvIP" class="provovip"')
    && fwHtml.includes('<div class="provovline"><span class="provovwhere">')
    && fwHtml.includes('id="fwmProvOvFix">修正IP</button><button id="fwmProvOvLog">日志</button>'),
    '连接地区限制下方两行：当前连接 IP 输入框 / 地区+修正IP+日志');
  assert(fwHtml.indexOf('当前连接IP:') > fwHtml.indexOf('id="fwmProvOpen"'), '当前连接 IP 行在连接地区限制下方');
  assert(!fwHtml.includes('判错时点'), '判定修正提示段已删除');
  ctx.provOverrideState = { current_ip: '240e:476:ab4e:d37::1', current_province: '四川',
    overrides: [{ prefix: '240e:476:ab4e:d37::/64', province: '四川' }] };
  const provHtml2 = ctx.provOverrideHTML('fwm');
  assert(!provHtml2.includes('已修正') && !provHtml2.includes('data-provovdel'),
    '已修正记录不内嵌显示（收进日志弹窗）');
  assert(provHtml2.indexOf('id="fwmProvOvIP"') < provHtml2.indexOf('class="provovwhere">四川')
    && provHtml2.indexOf('class="provovwhere">四川') < provHtml2.indexOf('id="fwmProvOvFix"')
    && provHtml2.indexOf('id="fwmProvOvFix"') < provHtml2.indexOf('id="fwmProvOvLog"'),
    '第二行顺序：地区、修正IP、日志');
  const provLogHtml = ctx.provOverrideLogHTML();
  assert(provLogHtml.includes('已修正 240e:476:ab4e:d37::/64 → 四川')
    && provLogHtml.includes('data-provovdel="240e:476:ab4e:d37::/64">删除</button>'),
    '日志弹窗列出已修正记录并带删除按钮');
  ctx.openProvOverrideLog('fwm');
  assert(el('#provovlogbody').innerHTML.includes('已修正 240e:476:ab4e:d37::/64')
    && el('#provovlogbox').classList.contains('open'), '点日志打开已修正记录弹窗');
  ctx.provOverrideState = { current_ip: '', current_province: '', overrides: [] };
  assert(ctx.provOverrideLogHTML().includes('暂无已修正记录'), '没有修正记录时日志弹窗显示暂无');
  ctx.provOverrideState = null;
  // 加载失败不再静默装空：该行显示失败原因
  ctx.provOverrideState = { error: '需要安全验证' };
  const provErrHtml = ctx.provOverrideHTML('fwm');
  assert(provErrHtml.includes('加载失败：需要安全验证'), '当前连接 IP 加载失败显示原因');
  ctx.provOverrideState = null;
  assert(fwHtml.includes('通过防火墙（nftables）按端口统一限制') && fwHtml.includes('节点 / 网页等') && !fwHtml.includes('SSH') &&
    fwHtml.includes('fail-closed') && fwHtml.includes('Docker 发布端口') && fwHtml.includes('CDN 回源'),
    '#fwmanage 显示按端口 nftables 说明（fail-closed/CDN/DNAT 口径，无 SSH 举例）');
  assert(fwHtml.includes(fwRisk), '#fwmanage 显示面板/网页端口防锁死提示');
  // 非节点端口（网页端口 8443）同样显示该区块，未设置时状态为未限制
  ctx.openFwManage(8443);
  const fwHtml2 = el('#fwmbody').innerHTML;
  assert(fwHtml2.includes('<h3>连接地区限制</h3>') && fwHtml2.includes('id="fwmProvStatus">未限制'), '普通网页端口也有连接地区限制，未设置时显示未限制');
  // 回到 443：点「连接地区限制」打开 #nodeprov 按端口模式
  ctx.openFwManage(443);
  responses['api/firewall/provinces'] = { ok: true, port_provinces: { '443': ['广东', '北京'] },
    province_db: { loaded: true, count: 34861, foreign_count: 9451, count_v6: 13676, foreign_count_v6: 5725, updated_at: '2026-12-24T22:00:00+08:00' },
    province_settings: { offline_only: false, official_sources_only: false } };
  const openP = el('#fwmProvOpen').onclick();
  if (openP && typeof openP.then === 'function') await openP;
  assert(el('#nodeprov').classList.contains('open'), '点连接地区限制打开 #nodeprov');
  assert(el('#nodeprovtitle').textContent === '连接地区限制 · 端口 443', '按端口模式标题显示端口 443');
  const provBody = el('#nodeprovbody').innerHTML;
  assert(provBody.includes('按端口统一生效') && provBody.includes('nftables') && provBody.includes('端口 443'), '按端口模式说明按端口 nftables 生效');
  assert(provBody.includes('fail-closed') && provBody.includes('回环/私网') && provBody.includes('CDN 边缘 IP') &&
    provBody.includes('Docker 发布端口') && !provBody.includes('sing-box 内核') && !provBody.includes('SSH'),
    '按端口模式文案：fail-closed/豁免/CDN/DNAT 口径，无关内核升级建议与 SSH 举例已去掉');
  assert(provBody.includes('全局开关，只影响节点连接限制'), '纯离线开关标注全局/对端口无意义');
  assert(!provBody.includes('判定方式：') && !provBody.includes('仅官方源：') && !provBody.includes('这是面板/网页服务端口：'),
    'v1.10.2：端口地区弹窗三处提示文案已删除（判定方式 / 防锁死提示 / 仅官方源说明）');
  assert(provBody.includes('已选 2 个') && (provBody.match(/data-prov="/g) || []).length === 34, '复用 34 省多选并回显已选');
  assert(provBody.includes('id="nProvDBRefresh"') && provBody.includes('id="nProvOfflineOnly"') && provBody.includes('id="nProvOfficialOnly"'), '按端口模式复用离线库更新与两个开关');
  assert(!provBody.includes(fwRisk), 'v1.10.2：按端口模式弹窗不再显示防锁死提示文案');
  // 弹窗叠层：#nodeprov 后追加到 body，盖在 #fwmanage 上面
  const bodyKids = ctx.document.body.children;
  assert(bodyKids.lastIndexOf(el('#nodeprov')) > bodyKids.lastIndexOf(el('#fwmanage')), '#nodeprov 叠在 #fwmanage 上面');
  // 改选省份后保存：POST /api/firewall/provinces，关 #nodeprov、保留 #fwmanage 并刷新状态
  ctx.nodeProvSel = new Set(['广东']);
  ctx.renderNodeProvBox();
  let fwProvBodies = [];
  const fwProvOrder = [];
  const realFetchFwProv = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nodes/provinces/refresh') fwProvOrder.push('refresh');
    if (url === 'api/firewall/provinces' && opts && opts.body) { fwProvOrder.push('save'); fwProvBodies.push(opts.body); }
    return realFetchFwProv(url, opts);
  };
  responses['api/nodes/provinces/refresh'] = { ok: true, province_db: { loaded: true, count: 34861 },
    province_settings: { offline_only: false, official_sources_only: false } };
  responses['api/firewall/provinces'] = { ok: true, port_provinces: { '443': ['广东'] },
    province_db: { loaded: true, count: 34861 }, province_settings: { offline_only: false, official_sources_only: false } };
  await el('#nProvSave').onclick({ currentTarget: el('#nProvSave') });
  ctx.fetch = realFetchFwProv;
  assert(JSON.stringify(fwProvOrder) === JSON.stringify(['save']), '已有离线库时端口地区限制直接保存不先更新');
  assert(fwProvBodies.length === 1 && JSON.parse(fwProvBodies[0]).port === 443 &&
    JSON.stringify(JSON.parse(fwProvBodies[0]).provinces) === JSON.stringify(['广东']), '保存端口地区限制走 /api/firewall/provinces 且带 port/provinces');
  assert(!el('#nodeprov').classList.contains('open'), '保存后关闭 #nodeprov');
  assert(el('#fwmanage').classList.contains('open'), '保存后 #fwmanage 保持打开');
  assert(el('#fwmProvWrap').innerHTML.includes('仅允许 广东 的中国 IP 连接'), '保存后 #fwmanage 状态同步刷新');
  assert(el('#toast').textContent.includes('端口 443 连接地区限制已保存'), '保存后 toast 提示端口地区限制');
  assert(adminJs.includes("postJSON('/api/firewall/provinces', {port, provinces: list})"), '前端保存端口地区限制接口路径正确');
  ctx.closeModal('nodeprov');
  ctx.closeModal('fwmanage');
}

// ---- v1.8.7 面板先刷新、服务器再重载 sing-box ----
{
  const savedFetch = ctx.fetch;
  const savedSetTimeout = ctx.setTimeout;
  const savedClearTimeout = ctx.clearTimeout;
  let timers = [];
  ctx.setTimeout = (fn, ms) => { timers.push({fn, ms}); return timers.length; };
  ctx.clearTimeout = () => {};
  const calls = [];
  let statusReply = {pending: false, running: false, generation: 1, done: 1};
  ctx.fetch = async (url, opts) => {
    calls.push(url);
    if (url === 'api/nodes/delete') return {ok: true, status: 200, json: async () => ({ok: true})};
    if (url === 'api/singbox/reload-ack') return {ok: true, status: 200, json: async () => ({pending: true, running: true, generation: 1, done: 0})};
    if (url === 'api/singbox/reload-status') return {ok: true, status: 200, json: async () => statusReply};
    return {ok: true, status: 200, json: async () => ({})};
  };
  ctx.srvCur = 'local';
  const d = await ctx.postJSON('/api/nodes/delete', {file: 'x.json'});
  assert(!d.error && calls.filter(u => u === 'api/nodes/delete').length === 1, '删除请求只发一次');
  assert(!calls.includes('api/singbox/reload-ack'), '刷新前不 ack（服务器不提前重载）');
  ctx.sbReloadAckNow(); // 模拟 loadNodes 刷新完成
  await new Promise(r => setImmediate(r));
  assert(calls.filter(u => u === 'api/singbox/reload-ack').length === 1, '列表刷新完成后立刻 ack');
  assert(el('#toast').textContent.includes('重载中'), 'ack 后显示 sing-box 重载中');
  // 跑掉轮询计时器：状态已完成，无失败提示
  for (const t of timers.splice(0)) { t.fn(); await new Promise(r => setImmediate(r)); }
  assert(calls.includes('api/singbox/reload-status'), '后台轮询重载状态确认恢复');

  // 重载失败要明确提示
  statusReply = {pending: false, running: false, generation: 2, done: 2, error: 'boom'};
  ctx.sbReloadWatching = {};
  ctx.sbReloadWatch(null, 2);
  for (const t of timers.splice(0)) { t.fn(); await new Promise(r => setImmediate(r)); }
  assert(el('#toast').textContent.includes('重载失败'), '重载失败明确提示不假装成功');

  // HTTP 错误（403）不重试、不误判断线
  calls.length = 0;
  ctx.fetch = async (url) => { calls.push(url); return {ok: false, status: 403, json: async () => ({error: 'forbidden'})}; };
  await ctx.sbReloadAck();
  assert(calls.length === 1 && !calls.includes('api/singbox/reload-status'), 'ack 遇 HTTP 错误不重试');

  ctx.fetch = savedFetch;
  ctx.setTimeout = savedSetTimeout;
  ctx.clearTimeout = savedClearTimeout;
}

// ---- v1.8.9 连接日志：节点卡片「日志」与管理端口标题栏「日志」 ----
{
  const adminJsLog = fs.readFileSync('web/admin.js', 'utf8');
  const webGoLog = fs.readFileSync('web.go', 'utf8');
  const cssLog = fs.readFileSync('web/admin.css', 'utf8');
  // 节点卡片：「日志」与 管理/链接/配置 同一行（.nacts），普通节点与临时隧道节点都有
  const plainCard = ctx.nodeCardHTML({ file: 'vless-ws-7.json', tag: 'vless-ws-7', protocol: 'vless', port: 24447, users: [] });
  const quickCard = ctx.nodeCardHTML({ file: 'vmess-ws-8.json', tag: 'vmess-ws-8', protocol: 'vmess', port: 8101, users: [], quick: true, quick_domain: 'a.trycloudflare.com' });
  for (const [name, html] of [['普通节点', plainCard], ['临时隧道节点', quickCard]]) {
    const acts = html.slice(html.indexOf('<div class="nacts">'), html.indexOf('</div>', html.indexOf('<div class="nacts">')));
    assert(acts.includes('data-nact="manage">管理<') && acts.includes('data-nact="links">链接<') &&
      acts.includes('data-nact="config">配置<') && acts.includes('data-nact="log">日志</button>') &&
      acts.indexOf('data-nact="config"') < acts.indexOf('data-nact="log"'),
      name + '卡片「日志」与管理/链接/配置在同一行、排在配置后面');
  }
  assert(!adminJsLog.includes('>连接日志</button>'), '节点日志按钮文字是「日志」，不放在连接限制/设备连接数量附近');
  // 弹窗结构
  const logStart = webGoLog.indexOf('<div class="modal" id="connlogbox">');
  const logHTML = webGoLog.slice(logStart, webGoLog.indexOf('<div class="modal"', logStart + 10));
  assert(logStart !== -1 && logHTML.includes('id="connlogtitle"') && logHTML.includes('id="connlogbody"') &&
    logHTML.includes('id="clogClear"') && logHTML.includes('id="clogRefresh"') && logHTML.includes('data-close="connlogbox"'),
    '#connlogbox 有标题、正文、清空、刷新、关闭');
  assert(cssLog.includes('#connlogbox .clogpre{') && cssLog.includes('font-family:ui-monospace') &&
    cssLog.includes('white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all;overflow-x:hidden;overflow-y:auto'),
    '日志区等宽、自动换行、不横向滚动');
  assert(!/#connlogbox \.clogpre\{[^}]*white-space:pre;/.test(cssLog) && !/#connlogbox \.clogpre\{[^}]*overflow:auto/.test(cssLog),
    '日志区不再 white-space:pre / 横向滚动');
  assert(logHTML.includes('id="clogClear">清空连接<'), '清空按钮默认「清空连接」');
  assert(cssLog.includes('@media (max-width:640px){\n  .modal#connlogbox{padding:8px}') &&
    cssLog.includes('#connlogbox .clogfilter input{font-size:16px}'), '手机端日志弹窗铺满、输入框 16px 不触发缩放');

  // 行为：点节点卡片「日志」打开弹窗并读日志
  const calls = [];
  const realFetchLog = ctx.fetch;
  let logReply = { ok: true, enabled: false, lines: [], size: 0, max: 1048576 };
  let toggleReply = { ok: true, enabled: true };
  let sumReply = { ok: true, enabled: true, summary: { since: '2026-12-25 22:00:00', until: '2026-12-26 22:00:00',
    counts: { '连接': 12, '拒绝': 3, '丢弃': 0, '认证失败': 5, '握手失败': 40, '到期': 1, '超流量': 0 }, drop_packets: 0,
    top_ips: [{ ip: '2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff', place: '境外', count: 30 }, { ip: '114.114.114.114', place: '江苏', count: 4 }],
    places: [{ place: '境外', count: 45 }, { place: '江苏', count: 4 }] } };
  ctx.fetch = async (url, opts) => {
    calls.push([url, opts && opts.body ? JSON.parse(opts.body) : null]);
    if (url.startsWith('api/connlog/summary?')) return { ok: true, status: 200, json: async () => sumReply };
    if (url.startsWith('api/connlog?')) return { ok: true, status: 200, json: async () => logReply };
    if (url === 'api/connlog/toggle') return { ok: true, status: 200, json: async () => toggleReply };
    if (url === 'api/connlog/clear') return { ok: true, status: 200, json: async () => ({ ok: true }) };
    return realFetchLog(url, opts);
  };
  ctx.nodesState.nodes = [{ file: 'vless-ws-7.json', tag: 'vless-ws-7' }];
  const card = { dataset: { file: 'vless-ws-7.json' } };
  const logBtn = { dataset: { nact: 'log' }, closest: sel => sel === '[data-file]' ? card : null };
  for (const [t, fn] of docListeners) if (t === 'click')
    await fn({ target: { closest: sel => sel === '[data-nact]' ? logBtn : null } });
  await new Promise(r => setImmediate(r));
  assert(el('#connlogbox').classList.contains('open'), '点节点「日志」打开连接日志弹窗');
  assert(el('#connlogtitle').textContent === '连接日志 · vless-ws-7', '弹窗标题带节点 tag');
  assert(calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500'), '按节点文件读日志');
  assert(el('#clogLines').textContent === '还没有记录' && el('#clogStat').textContent.includes('未开启记录') &&
    el('#clogStat').textContent.includes('/ 1024 KB'), '空日志与未开启状态、1 MiB 上限显示');
  const body = el('#connlogbody').innerHTML;
  assert(body.includes('id="clogOn"') && body.includes('id="clogIP"') && body.includes('按 IP 过滤') && body.includes('class="clogpre"'),
    '弹窗有开关、IP 过滤与日志区');
  // 用户要求：去掉长说明段与标签图例，只留有问题时的短警告
  assert(!body.includes('clogNote') && !body.includes('clogLegend') && !body.includes('每 3 秒随连接限制轮询') &&
    !body.includes('[连接] 新连上'), '节点日志弹窗没有长说明与标签图例');
  assert(body.includes('id="clogConn"') && body.includes('>连接</button>') && body.includes('id="clogDeny"') &&
    body.includes('>拒绝/丢弃</button>') && !body.includes('只看拒绝/丢弃') && body.indexOf('id="clogConn"') < body.indexOf('id="clogDeny"'),
    '两页芯片「连接」「拒绝/丢弃」（不再叫「只看拒绝/丢弃」）');
  assert(el('#clogConn').classList.contains('on') && !el('#clogDeny').classList.contains('on') && el('#clogClear').textContent === '清空连接',
    '默认「连接」页，清空按钮写「清空连接」');
  assert(el('#clogWarn').style.display === 'none', '没有警告时不显示警告行');
  // 拒绝/丢弃页：带 view=deny 重读，再点「连接」回来
  calls.length = 0;
  logReply = { ok: true, enabled: false, lines: [], size: 0, max: 1048576, kernel: { mode: 'journal', note: '跟随 journalctl -u sing-box', warn: 'sing-box 日志级别是 panic：ERROR 级的拒绝行会被吞掉' } };
  await el('#clogDeny').onclick();
  assert(calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500&view=deny'), '「拒绝/丢弃」页带 view=deny');
  assert(el('#clogDeny').classList.contains('on') && el('#clogDeny').getAttribute('aria-selected') === 'true' &&
    !el('#clogConn').classList.contains('on') && el('#clogClear').textContent === '清空拒绝', '芯片高亮、aria-selected、清空按钮写「清空拒绝」');
  assert(el('#clogLines').textContent === '没有拒绝/丢弃记录', '筛选无结果明确提示');
  assert(el('#clogWarn').style.display === '' && el('#clogWarn').textContent.includes('panic'), 'sing-box 日志级别会吞拒绝行时弹窗警告');
  calls.length = 0;
  logReply = { ok: true, enabled: false, lines: [], size: 0, max: 1048576 };
  // 拒绝页里 IP 过滤也带上 view=deny
  el('#clogIP').value = '8.8.4.4';
  await ctx.loadConnLog();
  assert(calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500&view=deny&ip=8.8.4.4'), 'IP 过滤作用在当前页');
  assert(el('#clogLines').textContent === '没有匹配 8.8.4.4 的拒绝/丢弃记录', '拒绝页过滤无结果提示');
  // 拒绝页清空只清拒绝
  const realConfirmDeny = ctx.confirmBox;
  let confirmText = '';
  ctx.confirmBox = async m => { confirmText = m; return true; };
  calls.length = 0;
  await el('#clogClear').onclick({ currentTarget: el('#clogClear') });
  const cld = calls.find(([u]) => u === 'api/connlog/clear');
  assert(cld && cld[1].view === 'deny' && cld[1].file === 'vless-ws-7.json' && confirmText.includes('连接记录不受影响') &&
    el('#toast').textContent.includes('拒绝/丢弃记录已清空'), '拒绝页清空带 view=deny，只清拒绝');
  ctx.confirmBox = realConfirmDeny;
  el('#clogIP').value = '';
  calls.length = 0;
  await el('#clogConn').onclick();
  assert(calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500') && !el('#clogDeny').classList.contains('on') &&
    el('#clogConn').classList.contains('on') && el('#clogClear').textContent === '清空连接' &&
    el('#clogWarn').style.display === 'none', '点「连接」回到连接页、警告消失');
  // 打开开关
  calls.length = 0;
  logReply = { ok: true, enabled: true, size: 2048, max: 1048576,
    lines: ['2026-12-26 20:00:03 [连接] 来源 8.8.8.8:1234（境外） TCP → a.com:443', '2026-12-26 20:00:00 [开启记录]'] };
  el('#clogOn').checked = true;
  await el('#clogOn').onchange();
  await new Promise(r => setImmediate(r));
  const tg = calls.find(([u]) => u === 'api/connlog/toggle');
  assert(tg && tg[1].kind === 'node' && tg[1].file === 'vless-ws-7.json' && tg[1].enabled === true, '开关走 /api/connlog/toggle');
  assert(el('#clogLines').textContent.startsWith('2026-12-26 20:00:03 [连接]') && el('#clogStat').textContent.includes('正在记录'),
    '开启后刷新显示日志（新的在前）');
  // 开启失败：开关回弹并报错
  toggleReply = { error: '开启连接日志需要 sing-box clash_api' };
  el('#clogOn').checked = false;
  await el('#clogOn').onchange();
  assert(el('#clogOn').checked === true && el('#toast').textContent.includes('clash_api'), '开关失败回弹并提示原因');
  toggleReply = { ok: true };
  // IP 过滤
  calls.length = 0;
  el('#clogIP').value = '8.8.8.8';
  await el('#clogRefresh').onclick({ currentTarget: el('#clogRefresh') });
  assert(calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500&ip=8.8.8.8'), '刷新带 IP 过滤参数');
  logReply = { ok: true, enabled: true, size: 0, max: 1048576, lines: [] };
  await ctx.loadConnLog();
  assert(el('#clogLines').textContent === '没有匹配 8.8.8.8 的记录', '过滤无结果时明确提示');
  // 清空
  const realConfirmLog = ctx.confirmBox;
  ctx.confirmBox = async () => true;
  calls.length = 0;
  await el('#clogClear').onclick({ currentTarget: el('#clogClear') });
  const cl = calls.find(([u]) => u === 'api/connlog/clear');
  assert(cl && cl[1].kind === 'node' && cl[1].file === 'vless-ws-7.json' && cl[1].view === 'conn' &&
    el('#toast').textContent.includes('连接记录已清空'), '连接页清空走 /api/connlog/clear 且只清连接');
  // 拒绝/丢弃页：内核记不到的失败给条件短提示（只在拒绝页）
  logReply = { ok: true, enabled: true, size: 0, max: 1048576, lines: ['2026-12-26 21:00:00 [认证失败] 来源 1.2.3.4:5（境外） 原因：UUID 不存在'],
    kernel: { mode: 'journal', auth_note: 'Hysteria2 密码错误时内核直接转给伪装站、不打日志' } };
  await el('#clogDeny').onclick();
  assert(el('#clogWarn').style.display === '' && el('#clogWarn').textContent.includes('Hysteria2') && el('#clogLines').textContent.includes('[认证失败]'),
    '拒绝页显示认证失败行与「内核不打日志」条件提示');
  await el('#clogConn').onclick();
  assert(el('#clogWarn').style.display === 'none', '连接页不显示认证提示');
  // 汇总页
  assert(body.includes('id="clogSum"') && body.includes('>汇总</button>') && body.indexOf('id="clogDeny"') < body.indexOf('id="clogSum"') &&
    body.includes('id="clogSumBox"'), '第三页「汇总」芯片与汇总区');
  calls.length = 0;
  await el('#clogSum').onclick();
  assert(calls.some(([u]) => u === 'api/connlog/summary?kind=node&file=vless-ws-7.json'), '汇总页读 /api/connlog/summary');
  assert(el('#clogSum').classList.contains('on') && el('#clogSum').getAttribute('aria-selected') === 'true' && !el('#clogConn').classList.contains('on'),
    '汇总芯片高亮');
  assert(el('#clogSumBox').style.display === '' && el('#clogLines').style.display === 'none' && el('#clogFilter').style.display === 'none' &&
    el('#clogClear').style.display === 'none', '汇总页隐藏日志区、IP 过滤与清空');
  const sh = el('#clogSumBox').innerHTML;
  assert(sh.includes('最近 24 小时') && sh.includes('<b>12</b>连接') && sh.includes('<b>5</b>认证失败') && sh.includes('<b>40</b>握手失败') &&
    sh.includes('<b>1</b>到期') && !sh.includes('丢弃</span>'), '节点汇总：各类计数（节点不显示丢弃）');
  assert(sh.includes('来源 IP 前 10') && sh.includes('1.</span><span class="clogip">2001:db8:aaaa') && sh.includes('<span class="clogpl">江苏</span><b>4</b>') &&
    sh.includes('按来源地') && sh.includes('<span class="clogpl">境外</span><b>45</b>'), '来源 IP 排行带来源地与次数、按来源地计数');
  assert(cssLog.includes('#connlogbox .clogsum{') && /#connlogbox \.clogsum\{[^}]*overflow-wrap:anywhere;word-break:break-all/.test(cssLog) &&
    cssLog.includes('#connlogbox .clogcounts{margin-top:8px;display:flex;flex-wrap:wrap'), '汇总区自动换行、计数块手机上自动折行');
  sumReply = { ok: true, enabled: false, summary: { since: 'a', until: 'b', counts: {}, top_ips: [], places: [] } };
  await ctx.loadConnLog();
  assert(el('#clogSumBox').innerHTML.includes('最近 24 小时没有记录') && el('#clogStat').textContent.includes('未开启记录'), '汇总无记录提示');
  sumReply = { error: 'boom' };
  await ctx.loadConnLog();
  assert(el('#clogSumBox').innerHTML.includes('读取失败：boom'), '汇总读取失败提示');
  calls.length = 0;
  await el('#clogConn').onclick();
  assert(el('#clogLines').style.display === '' && el('#clogFilter').style.display === '' && el('#clogClear').style.display === '' &&
    el('#clogSumBox').style.display === 'none' && calls.some(([u]) => u === 'api/connlog?kind=node&file=vless-ws-7.json&n=500&ip=8.8.8.8'), '回到连接页恢复日志区（IP 过滤保留）');
  ctx.confirmBox = realConfirmLog;
  ctx.closeModal('connlogbox');

  // 管理端口：「日志」在标题栏同一行、标题左边按钮靠右（spacer 之后、关闭图标之前）
  const fwmStart = webGoLog.indexOf('<div class="modal" id="fwmanage">');
  const fwmHead = webGoLog.slice(fwmStart, webGoLog.indexOf('</div>', webGoLog.indexOf('<div class="head">', fwmStart)));
  const pTitle = fwmHead.indexOf('id="fwmtitle"'), pSpacer = fwmHead.indexOf('class="spacer"'),
    pLog = fwmHead.indexOf('id="fwmLogOpen"'), pClose = fwmHead.indexOf('data-close="fwmanage"');
  assert(pTitle !== -1 && pTitle < pSpacer && pSpacer < pLog && pLog < pClose && fwmHead.includes('>日志</button>'),
    '管理端口标题栏：标题在左，「日志」靠右与标题同一行');
  assert(cssLog.includes('#fwmanage .sheet .head .headbtn{flex:none;') && cssLog.includes('white-space:nowrap}'), '标题栏日志按钮不换行不挤压');
  ctx.sysState.firewall = { allowed: [{ port: 60001, tcp: true, udp: true, tcp_ip: { mode: 'none', detail: '' }, udp_ip: { mode: 'none', detail: '' }, allowed_provinces: [] }], cdn: {} };
  ctx.openFwManage(60001);
  assert(el('#fwmtitle').textContent === '管理端口 60001', '管理端口标题');
  assert(!el('#fwmbody').innerHTML.includes('fwmLogOpen'), '日志按钮不在正文里，只在标题栏');
  calls.length = 0;
  logReply = { ok: true, enabled: false, lines: [], size: 0, max: 1048576, udp_supported: false };
  await el('#fwmLogOpen').onclick();
  await new Promise(r => setImmediate(r));
  assert(el('#connlogbox').classList.contains('open') && el('#fwmanage').classList.contains('open'), '端口日志弹窗叠在管理端口上');
  assert(el('#connlogtitle').textContent === '连接日志 · 端口 60001', '端口日志标题');
  assert(calls.some(([u]) => u === 'api/connlog?kind=port&port=60001&n=500'), '按端口读日志');
  assert(el('#clogWarn').textContent.includes('断开只记 TCP') && el('#clogWarn').style.display !== 'none', '读不到 conntrack 时短警告明说断开只记 TCP');
  const pbody = el('#connlogbody').innerHTML;
  assert(!pbody.includes('clogNote') && !pbody.includes('clogLegend') && !pbody.includes('[丢弃统计] 每分钟') &&
    pbody.includes('>拒绝/丢弃</button>') && !pbody.includes('只看拒绝/丢弃'), '端口日志弹窗也没有长说明与图例，只留两页芯片');
  assert(!el('#clogDeny').classList.contains('on') && el('#clogConn').classList.contains('on'), '换目标打开时回到「连接」页');
  calls.length = 0;
  logReply = { ok: true, enabled: true, lines: ['2026-12-26 20:00:00 [丢弃-地区] TCP 来源 8.8.8.8:5（境外）'], size: 10, max: 1048576,
    kernel: { nft: false, note: '本机没有 nft 命令：新连接与地区丢弃记不了' } };
  await el('#clogDeny').onclick();
  assert(calls.some(([u]) => u === 'api/connlog?kind=port&port=60001&n=500&view=deny'), '端口「拒绝/丢弃」页带 view=deny');
  assert(el('#clogLines').textContent.includes('[丢弃-地区]') && el('#clogWarn').textContent.includes('没有 nft'), '没有 nft 时弹窗明说');
  // 端口汇总：只显示 连接 / 丢弃，带计数器包数
  sumReply = { ok: true, enabled: true, summary: { since: 'a', until: 'b', counts: { '连接': 7, '丢弃': 2 }, drop_packets: 15,
    top_ips: [{ ip: '8.8.8.8', place: '境外', count: 2 }], places: [{ place: '境外', count: 9 }] } };
  calls.length = 0;
  await el('#clogSum').onclick();
  const psh = el('#clogSumBox').innerHTML;
  assert(calls.some(([u]) => u === 'api/connlog/summary?kind=port&port=60001') && psh.includes('<b>7</b>连接') && psh.includes('<b>2</b>丢弃') &&
    !psh.includes('认证失败') && psh.includes('共 15 个包'), '端口汇总：连接/丢弃与丢弃计数器包数');
  await el('#clogConn').onclick();
  calls.length = 0;
  el('#clogOn').checked = true;
  await el('#clogOn').onchange();
  const tgp = calls.find(([u]) => u === 'api/connlog/toggle');
  assert(tgp && tgp[1].kind === 'port' && tgp[1].port === 60001 && tgp[1].enabled === true, '端口日志开关带 port');
  toggleReply = { ok: true, enabled: true, warning: '本机没有 nft 命令' };
  el('#clogOn').checked = true;
  await el('#clogOn').onchange();
  assert(el('#toast').textContent.includes('已开启连接日志') && el('#toast').textContent.includes('没有 nft'), '开启成功但 nft 不可用时提示 warning');
  toggleReply = { ok: true };
  ctx.fetch = realFetchLog;
  ctx.closeModal('connlogbox');
  ctx.closeModal('fwmanage');
}

// ---- v1.10.4：自签证书带 SHA256 指纹时添加节点不开启 allow_insecure ----
{
  const webGoPin = fs.readFileSync('web.go', 'utf8');
  assert(webGoPin.includes('id="ncAllowInsecureHint"') && webGoPin.includes('证书指纹校验（pcs / pinSHA256），不再开启 allow_insecure'),
    '添加节点有自签指纹不再开启 allow_insecure 的提示');
  const savedNodesStatePin = ctx.nodesState;
  const savedSrvDataPin = Object.assign({}, ctx.srvData);
  ctx.nodesState = {
    nodes: [], kinds: [], reality_sites: ['www.iij.ad.jp'], cert_domains: ['node.example.com'], quick: [], public_ip: '203.0.113.9',
    vision_enc: false,
    combos: {
      protocols: [{ id: 'vless', label: 'VLESS' }, { id: 'anytls', label: 'AnyTLS' }],
      combos: comboRows,
      transport_labels: { tcp: 'TCP', native: '原生' },
      security_labels: { tls: 'TLS' },
      transport_order: ['tcp', 'native'],
    },
    self_shared: { domain: 'self', label: '自签证书（共享）', days: 3650, sha256: '1122', sha256_colon: '11:22:33', pin_sha256: '11%3A22%3A33', spki_sha256: 'SPKI-SHARED==' },
    self_certs: [{ domain: 'self.example.com', label: 'self.example.com（自签）', days: 3000, sha256: '4455', sha256_colon: '44:55:66', pin_sha256: '44%3A55%3A66', spki_sha256: 'SPKI-DOM==' }],
    outbound_options: [],
  };
  ctx.srvData.nodes = ctx.srvCur; ctx.srvData.selfsteal = ctx.srvCur;
  await ctx.openNodeCreate();
  el('#ncProto').value = 'anytls'; ctx.updateComboProto();
  el('#ncTransport').value = 'native'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  // 填已有自签域名（带 SHA256 指纹）
  el('#ncDomain').value = ''; el('#ncSelfDomain').value = 'self.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncAllowInsecure').checked === false && el('#ncAllowInsecure').disabled === true,
    '自签证书带 SHA256 指纹时 allow_insecure 默认不勾选并禁用');
  assert(el('#ncAllowInsecureHint').hidden === false, '自签证书带指纹时显示不开启 allow_insecure 提示');
  // 手动勾上后切到域名证书：恢复可用，提示隐藏
  el('#ncAllowInsecure').checked = true;
  el('#ncDomain').value = 'node.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncAllowInsecure').disabled === false && el('#ncAllowInsecureHint').hidden === true,
    '选域名证书时 allow_insecure 手动开关保留');
  // 切回共享自签（有指纹）：自动取消勾选并禁用
  el('#ncDomain').value = ''; el('#ncSelfDomain').value = ''; ctx.syncNcSelfDomain();
  assert(el('#ncAllowInsecure').checked === false && el('#ncAllowInsecure').disabled === true,
    '切回自签证书时自动取消勾选并禁用 allow_insecure');
  // 新自签域名（创建时自动生成带指纹证书）也禁用
  el('#ncSelfDomain').value = 'brand-new.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncAllowInsecure').checked === false && el('#ncAllowInsecure').disabled === true,
    '新自签域名自动生成指纹时也禁用 allow_insecure');
  // 提交体里即使强行勾选，自签带指纹也提交 false
  let pinBody = null;
  const realFetchPin = ctx.fetch;
  ctx.fetch = async (url, opts) => {
    if (url === 'api/nodes/create' && opts && opts.body) {
      pinBody = JSON.parse(opts.body);
      return { ok: true, status: 200, json: async () => ({ node: { tag: 'ok-pin' } }) };
    }
    if (url === 'api/nodes') {
      return { ok: true, status: 200, json: async () => ({
        nodes: [], kinds: [], reality_sites: ['www.iij.ad.jp'], cert_domains: ['node.example.com'], quick: [],
        public_ip: '203.0.113.9', vision_enc: false, combos: ctx.nodesState.combos,
        self_shared: ctx.nodesState.self_shared, self_certs: ctx.nodesState.self_certs, outbound_options: [],
      }) };
    }
    return realFetchPin(url, opts);
  };
  el('#ncAllowInsecure').checked = true; // 模拟强行勾选
  pinBody = null;
  await el('#ncGo').onclick();
  assert(pinBody && pinBody.allow_insecure === false, '自签带指纹提交体 allow_insecure 恒为 false');
  // VLESS + TCP + TLS + 自签证书：流控可选并可提交 xtls-rprx-vision
  el('#ncProto').value = 'vless'; ctx.updateComboProto();
  el('#ncTransport').value = 'tcp'; ctx.updateComboTransport();
  el('#ncSecurity').value = 'tls'; ctx.updateComboFields();
  el('#ncDomain').value = ''; el('#ncSelfDomain').value = 'self.example.com'; ctx.syncNcSelfDomain();
  assert(el('#ncTLSOptions').hidden === false, 'VLESS TCP+TLS 自签仍显示 TLS 细项');
  assert(el('#ncFlowWrap').hidden === false && el('#ncFlow').value === '', 'VLESS TCP+TLS 自签显示流控，默认无');
  assert(el('#ncAllowInsecure').disabled === true && el('#ncAllowInsecure').checked === false, 'VLESS TCP+TLS 自签禁用 allow_insecure');
  el('#ncFlow').value = 'xtls-rprx-vision';
  pinBody = null;
  await el('#ncGo').onclick();
  assert(pinBody && pinBody.flow === 'xtls-rprx-vision' && pinBody.self_domain === 'self.example.com' && pinBody.allow_insecure === false,
    'VLESS TCP+TLS 自签提交 flow=vision 且 allow_insecure=false');
  ctx.fetch = realFetchPin;
  ctx.nodesState = savedNodesStatePin;
  Object.assign(ctx.srvData, savedSrvDataPin);
  ctx.closeModal('nodecreate');
}

// ---- Tsubasa 单节点栏（节点入站页，添加只有端口输入）----
{
  const webGoT = fs.readFileSync('web.go', 'utf8');
  const adminSrcT = fs.readFileSync('web/admin.js', 'utf8');
  assert(webGoT.includes('<h2>Tsubasa 节点</h2>') && webGoT.includes('id="tsubasanode"'),
    '节点入站页有 Tsubasa 节点栏');
  const barSeg = webGoT.slice(webGoT.indexOf('<h2>Tsubasa 节点</h2>'), webGoT.indexOf('id="tsubasanode"'));
  assert((barSeg.match(/<input/g) || []).length === 1 && barSeg.includes('id="tsubasaPort"')
    && barSeg.includes('value="20000"') && !barSeg.includes('<select')
    && barSeg.includes('id="tsubasaAdd"'),
    'Tsubasa 添加只有端口输入（默认 20000）+ 添加按钮，不用选别的');
  assert(adminSrcT.includes("postJSON('/api/tsubasa/add', {port})"),
    'Tsubasa 添加只提交端口，后端自动安装生成链接');
  assert(adminSrcT.includes("if(d.warning) setTimeout(() => toast(d.warning, true), 1200);"),
    'Tsubasa 添加带 chrony 校时警告时单独弹警告，不盖成功提示');
  assert(adminSrcT.includes('配置、程序、端口放行一起删干净'),
    'Tsubasa 删除确认文案写明配置、程序、端口放行一起删');
  assert(adminSrcT.includes('tsubasa: SRV_STALE') && adminSrcT.includes('srvData.tsubasa'),
    'Tsubasa 栏切子机走 srvData/srvStale 防串台');

  ctx.renderTsubasa({node: null, orphan: false});
  assert(el('#tsubasanode').innerHTML.includes('还没有 Tsubasa 节点'), 'Tsubasa 空状态');
  assert(el('#tsubasaAddWrap').hidden === false, '没节点时显示端口输入+添加');

  const tLink = 'tsubasa://abcdefghijklmnopqrstuvwxyz234567@203.0.113.9:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa';
  const tLink6 = 'tsubasa://abcdefghijklmnopqrstuvwxyz234567@[2001:db8::1]:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa';
  assert(!tLink.includes('transport=auto') && !adminSrcT.includes('x-transport'),
    'Tsubasa 链接不带旧 transport=auto 参数');
  ctx.renderTsubasa({node: {port: 20000, port_end: 20007, version: '313.71', latest_version: '313.71', outdated: false, active: true,
    tcp_listen: true, link: tLink, link_ipv4: tLink, link_ipv6: tLink6, created_at: '2026-12-29 20:00:00'}});
  const tHTML = el('#tsubasanode').innerHTML;
  assert(tHTML.includes('运行中') && tHTML.includes('UDP 20000-20007') && tHTML.includes('TCP 20000')
    && tHTML.includes('v313.71'), 'Tsubasa 卡片显示运行状态/端口段/版本');
  assert(!tHTML.includes('运行的是旧版'), 'Tsubasa 新版不显示旧版升级提示');
  assert(tHTML.includes('data-tact="update"') && tHTML.includes('v313.71 更新</button>'),
    'Tsubasa 卡片版本号是更新按钮（v313.71 更新）');
  assert(adminSrcT.includes("postJSON('/api/tsubasa/update', {})")
    && adminSrcT.includes('节点端口/密码/链接不变') && adminSrcT.includes('已是最新版'),
    'Tsubasa 更新按钮点击直接更新并提示节点不变/已是最新');
  assert(tHTML.includes('data-tact="link">链接</button>') && tHTML.includes('data-tact="restart"')
    && tHTML.includes('data-tact="log"') && tHTML.includes('data-tact="delete"'),
    'Tsubasa 卡片有链接/重启/日志/删除按钮（复制按钮已改链接）');
  // 卡片三行结构：标题行只有名称/状态/更新按钮，操作按钮在元信息之后的
  // 独立按钮行（标题行塞满按钮曾把 tsubasa 挤成竖排单字母）
  const tTop = tHTML.slice(tHTML.indexOf('<div class="top">'), tHTML.indexOf('</div>'));
  assert(tTop.includes('<span class="name">tsubasa</span>') && tTop.includes('运行中')
    && tTop.includes('data-tact="update"') && !tTop.includes('data-tact="link"')
    && !tTop.includes('data-tact="delete"'),
    'Tsubasa 标题行只有名称/状态/更新按钮，操作按钮不在标题行');
  assert(tHTML.indexOf('UDP 20000-20007') < tHTML.indexOf('class="tsubasaacts"')
    && tHTML.indexOf('class="tsubasaacts"') < tHTML.indexOf('data-tact="link"'),
    'Tsubasa 元信息在操作按钮行之前（三行结构）');
  const cssSrcT = fs.readFileSync('web/admin.css', 'utf8');
  assert(cssSrcT.includes('.card.tsubasacard .top{gap:6px;flex-wrap:wrap')
    && cssSrcT.includes('.card.tsubasacard .name{flex:none;white-space:nowrap;overflow-wrap:normal}')
    && cssSrcT.includes('.card.tsubasacard .tsubasaacts{display:flex')
    && cssSrcT.includes('flex-wrap:wrap;margin-top:9px}'),
    'Tsubasa 标题不收缩不逐字换行、按钮行窄屏自动换行（CSS）');
  assert(adminSrcT.includes("linkCardHTML(n.link_ipv4, 'IPv4')")
    && adminSrcT.includes("linkCardHTML(n.link_ipv6, 'IPv6')")
    && adminSrcT.includes("openModal('linkbox')"),
    'Tsubasa 链接按钮弹出窗口列 IPv4/IPv6 两条链接卡');
  // 弹窗两条链接卡：IPv6 方括号、各自复制；缺 IPv6 只剩 IPv4 一条
  const tCards = ctx.linkCardHTML(tLink, 'IPv4') + ctx.linkCardHTML(tLink6, 'IPv6');
  assert(tCards.includes('IPv4') && tCards.includes('IPv6')
    && tCards.includes('[2001:db8::1]:20000')
    && (tCards.match(/data-copy=/g) || []).length === 2,
    'Tsubasa 链接弹窗 IPv4/IPv6 两条、v6 方括号、各自复制按钮');
  // 卡片不显示节点连接串/链接预览（huang 2026-12-30），链接只走弹窗
  assert(!tHTML.includes('tsubasa://') && !tHTML.includes('data-link=')
    && !tHTML.includes('字符）'),
    'Tsubasa 卡片不显示连接串/链接预览，只留链接按钮弹窗');
  assert(el('#tsubasaAddWrap').hidden === true && el('#tcount').textContent === '1 个',
    '已有 Tsubasa 节点时藏起添加（单节点，先删再加）');

  // 旧版节点（313.43）：卡片提示新版，点版本号按钮直接更新（节点不变）
  ctx.renderTsubasa({node: {port: 20000, port_end: 20007, version: '313.43', latest_version: '313.71', outdated: true,
    active: true, tcp_listen: false, link: tLink, link_ipv4: tLink, link_ipv6: '', created_at: ''}});
  const tOldHTML = el('#tsubasanode').innerHTML;
  assert(tOldHTML.includes('v313.43') && tOldHTML.includes('运行的是旧版 v313.43')
    && tOldHTML.includes('最新 v313.71') && tOldHTML.includes('点版本号按钮更新')
    && tOldHTML.includes('data-tact="update"') && tOldHTML.includes('v313.43 更新</button>'),
    'Tsubasa 旧版卡片提示有新版、点版本号按钮更新');

  ctx.renderTsubasa({node: {port: 20000, port_end: 20007, version: '313.71', latest_version: '313.71', outdated: false, active: false,
    tcp_listen: false, link: '', created_at: ''}});
  assert(el('#tsubasanode').innerHTML.includes('已停止')
    && el('#tsubasanode').innerHTML.includes('读不到公网 IP'),
    'Tsubasa 已停止/无公网 IP 时卡片明示，不给假链接');

  ctx.renderTsubasa({node: null, orphan: true});
  assert(el('#tsubasanode').innerHTML.includes('删除清理')
    && el('#tsubasaAddWrap').hidden === true,
    'Tsubasa 残留时显示删除清理并藏起添加');
  ctx.renderTsubasa({node: null, orphan: false});
}
