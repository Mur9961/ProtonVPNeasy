/*
 * ============================================================
 *  Proton VPN 免费服务器 OpenVPN 配置提取工具
 * ------------------------------------------------------------
 *  用途：从 Proton VPN 官网提取全部免费服务器的 OpenVPN 配置文件，
 *        按「操作系统 / 协议 / 国家」自动分类保存，支持断点续传。
 *
 *  原理：使用本机 Edge 浏览器的一个独立配置目录(profile)复用登录状态，
 *        调用官方接口生成与网页「下载」按钮完全相同的配置文件。
 *
 *  依赖：Node.js + 本目录下的 node_modules(playwright-core，已内置)。
 *  运行：双击同目录下的「提取免费服务器.bat」即可。
 *
 *  首次使用 / 登录过期：工具会自动打开浏览器窗口提示你手动登录，
 *        登录完成后回到命令窗口按回车即可继续(登录由你本人完成)。
 * ============================================================
 */
'use strict';

const { chromium } = require('playwright-core');
const fs = require('fs');
const path = require('path');
const readline = require('readline');

// ==================== 配置(一般不需要修改) ====================
const CONFIG = {
  // 访问 Proton 网站所需的代理；留空 = 直连（本机已连 VPN 时走隧道，或本机网络本身可达）
  proxy: process.env.PROTONVPN_PROXY || '',
  // 配置文件输出目录（默认：当前用户桌面下的「服务器/OpenVPN配置/免费服务器」）
  outRoot: process.env.PROTONVPN_OUTPUT || path.join(require('os').homedir(), 'Desktop', '服务器', 'OpenVPN配置', '免费服务器'),
  // 网站接口使用的版本标识
  appVersion: 'web-vpn-settings@5.0.423.0',
  locale: 'zh_CN',
};
// ============================================================

const TOOL_DIR = __dirname;
const PROFILE_DIR = path.join(TOOL_DIR, 'profile');
const LOG_DIR = path.join(TOOL_DIR, 'logs');

const SITE = 'https://account.protonvpn.com';
const URL_LOGICALS = SITE + '/api/vpn/v1/logicals?WithIpV6=1';
const URL_CONFIG = SITE + '/api/vpn/v1/config';

const COUNTRY_CN = {
  PL: '波兰', NL: '荷兰', CA: '加拿大', RO: '罗马尼亚', US: '美国',
  MX: '墨西哥', NO: '挪威', JP: '日本', CH: '瑞士', SG: '新加坡',
};

let logStream = null;
let LOG_PATH = null;
let rl = null;
let authError = false;
let AUTO_LOGIN = false;   // 界面拉起时无交互终端：自动弹浏览器等登录，成功后继续
let activeCtx = null;     // 当前浏览器上下文（收到终止信号时负责关掉）

// ---------------- 基础工具 ----------------
function log(msg) {
  const line = msg === undefined || msg === null ? '' : String(msg);
  console.log(line);
  if (logStream) {
    try { logStream.write(line + '\r\n'); } catch (e) { /* 忽略日志写入错误 */ }
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function tsStr() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
    '_' + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
}

function fmtDuration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return s + ' 秒';
  return Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒';
}

function pad(s, n) {
  s = String(s);
  return s + ' '.repeat(Math.max(0, n - s.length));
}

function makeAsk() {
  rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  let closed = false;
  rl.on('close', () => { closed = true; });
  return function ask(q) {
    return new Promise((resolve) => {
      if (closed) return resolve(null);
      let done = false;
      rl.question(q, (a) => { done = true; resolve(String(a).trim()); });
      rl.once('close', () => { if (!done) resolve(null); });
    });
  };
}

// ---------------- 接口相关 ----------------
function buildHeaders(uid) {
  return {
    'x-pm-uid': uid,
    'x-pm-appversion': CONFIG.appVersion,
    'x-pm-locale': CONFIG.locale,
    'accept': 'application/vnd.protonmail.v1+json',
    'referer': SITE + '/downloads',
  };
}

function extractConfig(body) {
  const looksRaw = (s) => typeof s === 'string' && s.includes('client') &&
    (s.includes('remote ') || s.includes('<tls-crypt>'));
  try {
    const j = JSON.parse(body);
    if (typeof j === 'string' && looksRaw(j)) return j;
    if (j && typeof j === 'object') {
      for (const v of Object.values(j)) if (looksRaw(v)) return v;
      for (const v of Object.values(j)) {
        if (v && typeof v === 'object') {
          for (const vv of Object.values(v)) if (looksRaw(vv)) return vv;
        }
      }
    }
  } catch (e) { /* 不是 JSON */ }
  if (looksRaw(body)) return body;
  return null;
}

function isFreeServer(s) {
  return /^[A-Z]{2}-FREE#\d+$/.test(String((s && s.Name) || ''));
}

function explainLaunchError(e) {
  const m = String((e && e.message) || e);
  if (m.includes("Executable doesn't exist") || m.includes('msedge')) {
    return '没有找到 Microsoft Edge 浏览器，请确认系统已安装 Edge。';
  }
  return m.split('\n')[0];
}

async function launchBrowser(mode) {
  const opts = {
    channel: 'msedge',
    headless: mode === 'headless',
  };
  if (CONFIG.proxy) opts.proxy = { server: CONFIG.proxy };
  return chromium.launchPersistentContext(PROFILE_DIR, opts);
}

async function detectUidFromCookies(ctx) {
  // 注意：不要用「按 URL 过滤」的 cookie 查询（AUTH- 是路径限定的，按 URL 查会查不到），
  // 直接全量查询再按名字筛选。可能同时存在多个 AUTH-<uid>（旧会话残留 + 新登录），
  // 这里全部取出来，交给 checkSession 逐个请求验证，不能只拿第一个猜。
  let cookies = [];
  try { cookies = await ctx.cookies(); } catch (e) { }
  const uids = [];
  for (const c of cookies) {
    if (c.name.startsWith('AUTH-')) {
      const uid = c.name.slice('AUTH-'.length);
      if (uid && !uids.includes(uid)) uids.push(uid);
    }
  }
  return uids;
}

async function checkSession(ctx) {
  const uids = await detectUidFromCookies(ctx);
  if (!uids.length) return { state: 'need-login' };

  let last = { state: 'need-login' };
  for (const uid of uids) {
    let r;
    try {
      r = await ctx.request.get(URL_LOGICALS, { headers: buildHeaders(uid), timeout: 30000 });
    } catch (e) {
      return { state: 'network', detail: String((e && e.message) || e).split('\n')[0] };
    }
    if (r.status() === 200) {
      try {
        const j = await r.json();
        if (Array.isArray(j.LogicalServers) && j.LogicalServers.length) {
          return { state: 'ok', uid, servers: j.LogicalServers };
        }
      } catch (e) { /* 解析失败 */ }
      last = { state: 'bad-response' };
      continue;
    }
    if (r.status() === 401 || r.status() === 403) {
      last = { state: 'need-login' };
      continue;
    }
    last = { state: 'http', code: r.status() };
  }
  return last;
}

// ---------------- 登录 / 会话保障 ----------------
async function ensureSession(ask) {
  // 界面拉起时没有终端可交互：不能停在 ask() 等回车，失败就等几秒自动重试
  const nonInteractive = AUTO_LOGIN || !(process.stdin && process.stdin.isTTY);
  for (let round = 1; round <= 6; round++) {
    let ctx = null;
    try {
      ctx = await launchBrowser('headless');
    } catch (e) {
      log('【错误】无法启动浏览器：' + explainLaunchError(e));
      return null;
    }

    const st = await checkSession(ctx);

    if (st.state === 'ok') {
      log('登录状态：正常 ✔');
      return { ctx, uid: st.uid, servers: st.servers };
    }

    if (st.state === 'network') {
      log('');
      log('【网络错误】无法连接 Proton 网站' + (st.detail ? '（' + st.detail + '）' : '。'));
      log('请检查：');
      if (CONFIG.proxy) log('  1) 代理服务器 ' + CONFIG.proxy + ' 是否可用；');
      log((CONFIG.proxy ? '  2' : '  1') + ') 本机网络能否访问 account.protonvpn.com（可先连上 VPN 或打开局域网共享后重试）；');
      await ctx.close().catch(() => {});
      if (nonInteractive) {
        if (round < 6) {
          log('3 秒后自动重试（第 ' + round + ' 次失败，最多 6 次）…');
          await sleep(3000);
          continue;
        }
        return null;
      }
      const a = await ask('按【回车】重试，或输入 q 退出：');
      if (a === null || a.toLowerCase() === 'q') return null;
      continue;
    }

    if (st.state === 'need-login') {
      await ctx.close().catch(() => {});
      await sleep(500);
      log('');
      log('【需要登录】未检测到有效的登录状态（首次使用或登录已过期）。');
      // 非交互模式（界面拉起）：没有终端可以按回车，自动弹浏览器并轮询登录态；
      // 用户在浏览器里登录完成就继续，窗口关掉或超时则放弃。
      if (nonInteractive) {
        log('正在打开浏览器窗口，请在弹出的窗口里登录 Proton 账号（登录成功后自动继续）…');
        let vctx = null;
        try {
          vctx = await launchBrowser('visible');
        } catch (e) {
          log('【错误】无法启动浏览器：' + explainLaunchError(e));
          return null;
        }
        activeCtx = vctx;
        const page = vctx.pages()[0] || (await vctx.newPage());
        await page.goto(SITE + '/downloads', { timeout: 90000 }).catch(() => {});
        const deadline = Date.now() + 300000;
        let lastNote = 0;
        while (Date.now() < deadline) {
          await sleep(3000);
          if (!vctx.pages().length) {
            log('浏览器窗口已关闭，取消登录。');
            activeCtx = null;
            return null;
          }
          const st2 = await checkSession(vctx);
          if (st2.state === 'ok') {
            log('登录成功 ✔');
            activeCtx = null;
            return { ctx: vctx, uid: st2.uid, servers: st2.servers };
          }
          if (Date.now() - lastNote >= 30000) {
            lastNote = Date.now();
            const why = st2.state === 'need-login' ? '尚未检测到登录会话'
              : st2.state === 'http' ? ('接口返回 HTTP ' + st2.code)
              : st2.state === 'bad-response' ? '接口返回内容异常'
              : st2.state === 'network' ? ('网络错误 ' + (st2.detail || ''))
              : st2.state;
            log('等待登录中… ' + why + '（在浏览器窗口登录 Proton 账号，最多等 5 分钟）');
          }
        }
        log('等待登录超时（5 分钟），已取消。');
        await vctx.close().catch(() => {});
        activeCtx = null;
        return null;
      }
      log('即将打开一个浏览器窗口，请在该窗口里登录你的 Proton 账号。');
      log('登录成功后（能看到 Proton 页面），回到本窗口按【回车】继续。');
      const a0 = await ask('按【回车】打开浏览器窗口…（输入 q 退出）：');
      if (a0 === null || a0.toLowerCase() === 'q') return null;

      let vctx = null;
      try {
        vctx = await launchBrowser('visible');
      } catch (e) {
        log('【错误】无法启动浏览器：' + explainLaunchError(e));
        return null;
      }
      const page = vctx.pages()[0] || (await vctx.newPage());
      await page.goto(SITE + '/downloads', { timeout: 90000 }).catch(() => {});

      const a1 = await ask('登录完成后按【回车】继续…（输入 q 放弃）：');
      if (a1 === null || a1.toLowerCase() === 'q') {
        await vctx.close().catch(() => {});
        return null;
      }
      const st2 = await checkSession(vctx);
      if (st2.state === 'ok') {
        log('登录成功 ✔');
        return { ctx: vctx, uid: st2.uid, servers: st2.servers };
      }
      if (st2.state === 'network') {
        log('【网络错误】' + (st2.detail || '无法连接。'));
      } else {
        log('还没有检测到有效登录（可能登录尚未完成）。');
      }
      await vctx.close().catch(() => {});
      await sleep(500);
      continue;
    }

    // 其它异常状态
    log('【异常】接口返回状态：' + (st.code || st.state));
    await ctx.close().catch(() => {});
    if (nonInteractive) {
      if (round < 6) {
        log('3 秒后自动重试（第 ' + round + ' 次失败，最多 6 次）…');
        await sleep(3000);
        continue;
      }
      return null;
    }
    const a = await ask('按【回车】重试，或输入 q 退出：');
    if (a === null || a.toLowerCase() === 'q') return null;
  }
  log('多次尝试后仍未成功，程序退出。');
  return null;
}

// ---------------- 下载 ----------------
async function fetchOne(ctx, uid, s, cc, plat, proto, target, dir) {
  const url = URL_CONFIG + '?LogicalID=' + encodeURIComponent(s.ID) +
    '&Country=' + cc + '&Platform=' + plat + '&Protocol=' + proto;
  let r;
  try {
    r = await ctx.request.get(url, { headers: buildHeaders(uid), timeout: 90000 });
  } catch (e) {
    const m = String((e && e.message) || e).split('\n')[0];
    return { status: 'err', detail: '网络错误(' + m.slice(0, 60) + ')' };
  }
  if (r.status() === 401 || r.status() === 403) return { status: 'auth' };
  if (r.status() !== 200) return { status: 'err', detail: 'HTTP ' + r.status() };
  const body = await r.text().catch(() => '');
  const cfg = extractConfig(body);
  if (!cfg || cfg.length < 500) return { status: 'err', detail: '返回内容异常' };
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(target, cfg, 'utf8');
  return { status: 'ok', size: Buffer.byteLength(cfg, 'utf8') };
}

async function runDownload(ctx, uid, servers, platforms, protocols, force) {
  const free = servers.filter(isFreeServer).sort((a, b) => String(a.Name).localeCompare(String(b.Name)));
  if (!free.length) {
    log('没有找到免费服务器，请确认账号状态后重试。');
    return;
  }
  fs.mkdirSync(CONFIG.outRoot, { recursive: true });
  // 本次官方免费服务器清单（权威）：界面按它判断哪些本地配置已下线。
  // 必须每次覆盖写，且只写本次真实返回的列表——下载目录会累积旧文件，不能拿目录当清单。
  try {
    fs.writeFileSync(path.join(CONFIG.outRoot, '官方清单.json'),
      JSON.stringify({ generatedAt: new Date().toISOString(), count: free.length, servers: free.map((s) => String(s.Name)) }, null, 2),
      'utf8');
  } catch (e) {
    log('（官方清单.json 写入失败：' + String((e && e.message) || e) + '）');
  }

  const jobs = [];
  for (const plat of platforms) {
    for (const proto of protocols) {
      for (const s of free) jobs.push({ plat, proto, s });
    }
  }

  log('');
  log('免费服务器：' + free.length + ' 台');
  log('本次任务：' + platforms.join(' + ') + ' × ' + protocols.map((x) => x.toUpperCase()).join(' + ') +
    '，共 ' + jobs.length + ' 个文件');
  if (!force) log('已存在的文件会自动跳过（中途中断也没关系，重跑自动补缺）。');
  log('开始时间：' + new Date().toLocaleString('zh-CN'));
  log('');

  const stats = { ok: 0, skip: 0, fail: 0 };
  const failed = [];
  const t0 = Date.now();
  const total = jobs.length;
  let done = 0;

  for (const job of jobs) {
    done++;
    const name = String(job.s.Name);
    const cc = name.slice(0, 2);
    const country = COUNTRY_CN[cc] || cc;
    const dir = path.join(CONFIG.outRoot, job.plat, job.proto === 'udp' ? 'UDP' : 'TCP', country);
    const target = path.join(dir, name + '.ovpn');
    const tag = '[' + String(done).padStart(3) + '/' + total + '] ';
    const label = pad(job.plat, 8) + pad(job.proto.toUpperCase(), 4) + pad(country, 6) + name;

    if (!force && fs.existsSync(target) && fs.statSync(target).size > 500) {
      stats.skip++;
      log(tag + '跳过   ' + label + ' (已存在)');
      continue;
    }

    let res = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      res = await fetchOne(ctx, uid, job.s, cc, job.plat, job.proto, target, dir);
      if (res.status === 'ok' || res.status === 'auth') break;
      await sleep(2000);
    }

    if (res.status === 'ok') {
      stats.ok++;
      log(tag + '保存   ' + label + ' (' + res.size + ' 字节)');
      await sleep(220);
    } else if (res.status === 'auth') {
      authError = true;
      stats.fail++;
      failed.push(label + ' -> 登录状态失效');
      log(tag + '失败   ' + label + ' (登录状态失效)');
      break;
    } else {
      stats.fail++;
      failed.push(label + ' -> ' + (res.detail || '未知错误'));
      log(tag + '失败   ' + label + ' (' + (res.detail || '未知错误') + ')');
      await sleep(400);
    }
  }

  log('');
  log('================ 处理完成 ================');
  log('新增/更新：' + stats.ok + ' 个');
  log('已存在跳过：' + stats.skip + ' 个');
  log('失败：      ' + stats.fail + ' 个');
  log('本次耗时：  ' + fmtDuration(Date.now() - t0));
  if (failed.length) {
    log('失败清单（最多显示 20 个）：');
    failed.slice(0, 20).forEach((f) => log('   ' + f));
    if (failed.length > 20) log('   ... 其余 ' + (failed.length - 20) + ' 个略');
    log('提示：直接重新运行本工具即可自动补齐缺失的文件。');
  }
  if (authError) {
    log('提示：登录状态可能已失效，请重新运行本工具并重新登录。');
  }
  log('');
  log('---- 文件统计与校验 ----');
  const v = refreshOutputs();
  if (!v) return;
  const comboText = Object.keys(v.combos).sort().map((k) => k + ' ' + v.combos[k] + ' 个').join('    ');
  if (comboText) log('分类统计：' + comboText);
  log('校验结果：' + v.valid + ' / ' + v.count + ' 个文件有效' + (v.bad ? ('，异常 ' + v.bad + ' 个') : ' ✔'));
  log('文件清单：' + path.join(CONFIG.outRoot, '文件清单.csv') + '（已刷新）');
  log('输出目录：' + CONFIG.outRoot);
}

// ---------------- 清单 / README 刷新 ----------------
function walkOvpn(dir) {
  const out = [];
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop();
    let items = [];
    try { items = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { continue; }
    for (const it of items) {
      const p = path.join(d, it.name);
      if (it.isDirectory()) stack.push(p);
      else if (it.name.toLowerCase().endsWith('.ovpn')) out.push(p);
    }
  }
  return out;
}

function refreshOutputs() {
  if (!fs.existsSync(CONFIG.outRoot)) {
    log('输出目录还不存在，跳过统计。');
    return null;
  }
  const files = walkOvpn(CONFIG.outRoot);
  let valid = 0;
  let bad = 0;
  const rows = [];
  const countries = new Set();
  const combos = {};
  for (const f of files) {
    const rel = path.relative(CONFIG.outRoot, f);
    const parts = rel.split(path.sep);
    let size = 0;
    try { size = fs.statSync(f).size; } catch (e) { }
    let ok = false;
    try {
      const t = fs.readFileSync(f, 'utf8');
      ok = t.includes('client') && t.includes('<tls-crypt>') && t.includes('remote ') && size > 500;
    } catch (e) { }
    if (ok) valid++; else bad++;
    if (parts.length >= 4) {
      const plat = parts[0];
      const proto = parts[1];
      const country = parts[2];
      const fname = parts[3];
      countries.add(country);
      const key = plat + '/' + proto;
      combos[key] = (combos[key] || 0) + 1;
      rows.push([plat, proto, country, fname, size]);
    }
  }
  rows.sort((a, b) => a.join('/').localeCompare(b.join('/')));
  try {
    const csv = ['\uFEFF平台,协议,国家,文件名,大小(字节)'];
    for (const r of rows) csv.push(r.join(','));
    fs.writeFileSync(path.join(CONFIG.outRoot, '文件清单.csv'), csv.join('\r\n'), 'utf8');
  } catch (e) {
    log('（文件清单.csv 写入失败：' + String(e.message || e) + '）');
  }

  const readmePath = path.join(CONFIG.outRoot, 'README-说明.txt');
  if (!fs.existsSync(readmePath)) {
    try {
      const lines = [];
      lines.push('Proton VPN 免费服务器 · OpenVPN 配置文件');
      lines.push('========================================');
      lines.push('');
      lines.push('来源：    https://account.protonvpn.com/downloads');
      lines.push('         （由「提取免费服务器」工具自动生成）');
      lines.push('生成日期：' + new Date().toLocaleDateString('zh-CN'));
      lines.push('账号类型：免费版（仅含免费服务器 *-FREE#）');
      lines.push('');
      lines.push('【目录结构】');
      lines.push('Windows\\UDP|TCP\\<国家>\\<服务器>.ovpn');
      lines.push('macOS\\UDP|TCP\\<国家>\\<服务器>.ovpn');
      lines.push('');
      lines.push('【文件数量】共 ' + files.length + ' 个 .ovpn 文件，覆盖 ' + countries.size + ' 个国家');
      lines.push('');
      lines.push('【使用方法】');
      lines.push('1. 安装 OpenVPN 客户端（Windows: OpenVPN GUI；macOS: Tunnelblick）。');
      lines.push('2. 导入 .ovpn 文件。');
      lines.push('3. 连接时输入 OpenVPN 凭据（见 ProtonVPN 文件夹里的 OpenVPN ID.txt）。');
      lines.push('4. 优先用 UDP；连不上时换 TCP（443 等端口更容易穿透封锁）。');
      fs.writeFileSync(readmePath, '\uFEFF' + lines.join('\r\n'), 'utf8');
    } catch (e) { }
  }
  return { count: files.length, valid, bad, countries: countries.size, combos };
}

function printServerList(servers) {
  const free = servers.filter(isFreeServer);
  if (!free.length) {
    log('没有找到免费服务器。');
    return;
  }
  const byCC = {};
  for (const s of free) {
    const cc = String(s.Name).slice(0, 2);
    (byCC[cc] = byCC[cc] || []).push(String(s.Name));
  }
  log('');
  log('当前免费服务器（共 ' + free.length + ' 台）：');
  Object.keys(byCC)
    .sort((a, b) => byCC[b].length - byCC[a].length)
    .forEach((cc) => {
      const names = byCC[cc].sort((a, b) => String(a).localeCompare(String(b)));
      log('  ' + pad(COUNTRY_CN[cc] || cc, 6) + '(' + byCC[cc].length + ' 台)：' + names.join(', '));
    });
}

// ---------------- 收尾 ----------------
async function finalize() {
  if (LOG_PATH) log('本次运行日志：' + LOG_PATH);
  try { if (rl) rl.close(); } catch (e) { }
  await sleep(150);
  try { if (logStream) logStream.end(); } catch (e) { }
  await sleep(200);
}

// ---------------- 主流程 ----------------
async function main() {
  let cliAction = null;
  let cliForce = false;
  for (const a of process.argv.slice(2)) {
    if (a === '--all' || a === '--both') cliAction = 'all';
    else if (a === '--windows') cliAction = 'windows';
    else if (a === '--macos') cliAction = 'macos';
    else if (a === '--list') cliAction = 'list';
    else if (a === '--force') cliForce = true;
    else if (a === '--auto-login') AUTO_LOGIN = true;
    else if (a.startsWith('--out=')) CONFIG.outRoot = a.slice(6);
    else if (a.startsWith('--proxy=')) CONFIG.proxy = a.slice(8);
  }
  if (cliForce && !cliAction) cliAction = 'all';
  if (AUTO_LOGIN && !cliAction) cliAction = 'all';

  fs.mkdirSync(LOG_DIR, { recursive: true });
  LOG_PATH = path.join(LOG_DIR, '提取日志_' + tsStr() + '.txt');
  logStream = fs.createWriteStream(LOG_PATH, { flags: 'a' });
  logStream.write('\uFEFF');
  const ask = makeAsk();

  log('==================================================');
  log('   Proton VPN 免费服务器配置提取工具  v1.0');
  log('==================================================');
  log('输出目录：' + CONFIG.outRoot);
  log('代理地址：' + (CONFIG.proxy || '（直连）'));
  log('');

  const session = await ensureSession(ask);
  if (!session) {
    await finalize();
    return;
  }
  const { ctx, uid, servers } = session;

  let action = cliAction;
  let force = cliForce;

  while (!action) {
    log('');
    log('请选择要执行的操作：');
    log('   1. 下载 / 更新全部配置（Windows + macOS，UDP + TCP；已有文件自动跳过）  ← 推荐');
    log('   2. 只下载 / 更新 Windows 版（UDP + TCP）');
    log('   3. 只下载 / 更新 macOS 版（UDP + TCP）');
    log('   4. 强制重新下载全部（覆盖已有文件，耗时较长）');
    log('   5. 查看当前免费服务器清单');
    log('   0. 退出');
    const a = await ask('请输入序号并回车（直接回车 = 1）：');
    if (a === null || a === '0') {
      log('已退出。');
      break;
    }
    if (a === '' || a === '1') action = 'all';
    else if (a === '2') action = 'windows';
    else if (a === '3') action = 'macos';
    else if (a === '4') {
      const c = await ask('强制重下会覆盖全部已有文件，确定继续吗？(y/N)：');
      if (c && c.toLowerCase() === 'y') { action = 'all'; force = true; }
      else log('已取消。');
    } else if (a === '5') action = 'list';
    else log('输入无效，请输入 0-5 之间的数字。');
  }

  if (action === 'list') {
    printServerList(servers);
  } else if (action) {
    const platforms = action === 'windows' ? ['Windows'] : action === 'macos' ? ['macOS'] : ['Windows', 'macOS'];
    await runDownload(ctx, uid, servers, platforms, ['udp', 'tcp'], force);
  }

  await ctx.close().catch(() => { });
  await sleep(300);
  await finalize();
}

process.on('SIGINT', () => {
  log('');
  log('已手动中断。已下载的文件都保留着，下次运行会自动跳过它们。');
  try { if (logStream) logStream.end(); } catch (e) { }
  process.exit(130);
});

process.on('SIGTERM', () => {
  // 界面点「取消」或退出时会终止本进程：顺手把登录/下载用的浏览器关掉，别留孤儿窗口
  log('');
  log('已取消。已下载的文件都保留着，下次运行会自动跳过它们。');
  const finish = () => {
    try { if (logStream) logStream.end(); } catch (e) { }
    process.exit(143);
  };
  if (activeCtx) {
    activeCtx.close().catch(() => { }).then(() => setTimeout(finish, 300));
  } else {
    setTimeout(finish, 100);
  }
});

process.on('unhandledRejection', (e) => {
  log('【程序异常】' + String((e && e.message) || e).split('\n')[0]);
});

main().catch(async (e) => {
  log('【程序异常】' + String((e && e.message) || e).split('\n')[0]);
  process.exitCode = 1;
  await finalize();
  process.exit(1);
});
