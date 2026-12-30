// CF Mailbox — 单文件 Cloudflare Workers 邮箱服务
// 零 npm 依赖 / 自动建表 / 自动生成签名密钥 / 支持注册、登录、收信、读信
// 部署后在 Cloudflare Email Routing 设置 Catch-all -> Send to a Worker 即可收信

const SEC_MS = 7 * 24 * 3600 * 1000;
let schemaReady = false;

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS users (address TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, to_address TEXT NOT NULL, from_address TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, raw TEXT NOT NULL, received_at INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_messages_to ON messages(to_address, received_at DESC)",
  "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS drafts (id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, to_address TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, updated_at INTEGER NOT NULL)"
];

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomHex(n) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
}

async function ensureSchema(env) {
  if (schemaReady) return;
  for (const sql of SCHEMA) await env.DB.prepare(sql).run();
  try { await env.DB.prepare("ALTER TABLE messages ADD COLUMN starred INTEGER NOT NULL DEFAULT 0").run(); } catch { /* column exists */ }
  schemaReady = true;
}

async function getSessionSecret(env) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key = 'session_secret'").first();
  if (row && row.value) return row.value;
  const secret = randomHex(32);
  await env.DB.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES ('session_secret', ?)").bind(secret).run();
  const saved = await env.DB.prepare("SELECT value FROM settings WHERE key = 'session_secret'").first();
  return saved ? saved.value : secret;
}

async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations: 100000, hash: "SHA-256" }, key, 256
  );
  return bytesToHex(new Uint8Array(bits));
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return bytesToHex(new Uint8Array(sig));
}

async function makeSession(address, env) {
  const exp = Date.now() + SEC_MS;
  const payload = `${address}|${exp}`;
  const sig = await hmacHex(await getSessionSecret(env), payload);
  return `${btoa(payload)}.${sig}`;
}

async function readSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const m = cookie.match(/(?:^|;\s*)cf_session=([^;]+)/);
  if (!m) return null;
  try {
    const [encoded, sig] = decodeURIComponent(m[1]).split(".");
    if (!encoded || !sig) return null;
    const payload = atob(encoded);
    const expect = await hmacHex(await getSessionSecret(env), payload);
    if (sig.length !== expect.length) return null;
    let diff = 0;
    for (let i = 0; i < sig.length; i++) diff |= sig.charCodeAt(i) ^ expect.charCodeAt(i);
    if (diff !== 0) return null;
    const idx = payload.lastIndexOf("|");
    const address = payload.slice(0, idx);
    const exp = Number(payload.slice(idx + 1));
    if (!address || !Number.isFinite(exp) || exp < Date.now()) return null;
    return address;
  } catch {
    return null;
  }
}

function getDomain(env, request) {
  const configured = (env.MAIL_DOMAIN || "").trim().toLowerCase().replace(/^@/, "");
  if (configured && configured !== "example.com") return configured;
  const host = new URL(request.url).hostname.toLowerCase();
  if (host.endsWith(".workers.dev") || host.endsWith(".pages.dev") || host === "localhost") return "";
  const parts = host.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : "";
}

function json(data, status = 200, cookieValue = null) {
  const headers = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" };
  if (cookieValue !== null) {
    headers["Set-Cookie"] = cookieValue === ""
      ? "cf_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
      : "cf_session=" + encodeURIComponent(cookieValue) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + (SEC_MS / 1000);
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function decodeCharset(bytes, charset) {
  let cs = (charset || "utf-8").toLowerCase().replace(/["']/g, "").trim();
  if (/^(gbk|gb2312|gb18030)$/.test(cs)) cs = "gb18030";
  try { return new TextDecoder(cs, { fatal: false }).decode(bytes); }
  catch { return new TextDecoder("utf-8", { fatal: false }).decode(bytes); }
}

function decodeMimeText(str) {
  return str.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, cs, enc, text) => {
    try {
      let bytes;
      if (enc.toUpperCase() === "B") {
        bytes = Uint8Array.from(atob(text), c => c.charCodeAt(0));
      } else {
        const clean = text.replace(/_/g, " ");
        const out = [];
        for (let i = 0; i < clean.length; i++) {
          if (clean[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(clean.slice(i + 1, i + 3))) {
            out.push(parseInt(clean.slice(i + 1, i + 3), 16)); i += 2;
          } else if (clean.charCodeAt(i) < 256) out.push(clean.charCodeAt(i));
          else for (const b of new TextEncoder().encode(clean[i])) out.push(b);
        }
        bytes = new Uint8Array(out);
      }
      return decodeCharset(bytes, cs);
    } catch { return text; }
  });
}

function getHeader(head, name) {
  const lines = head.split(/\r?\n/);
  let value = "", found = false;
  for (const line of lines) {
    const m = line.match(new RegExp("^" + name + ":\\s*(.*)$", "i"));
    if (m) { value = m[1].trim(); found = true; continue; }
    if (found && /^[ \t]+/.test(line)) { value += " " + line.trim(); continue; }
    if (found) break;
  }
  return decodeMimeText(value);
}

function decodeBody(body, encoding, charset) {
  const enc = (encoding || "").toLowerCase();
  let bytes;
  if (enc.includes("base64")) {
    try {
      const clean = body.replace(/\s+/g, "").slice(0, 400000);
      const bin = atob(clean);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    } catch { return body.slice(0, 30000); }
  } else if (enc.includes("quoted-printable")) {
    const clean = body.replace(/=\r?\n/g, "");
    const out = [];
    for (let i = 0; i < clean.length; i++) {
      if (clean[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(clean.slice(i + 1, i + 3))) {
        out.push(parseInt(clean.slice(i + 1, i + 3), 16)); i += 2;
      } else if (clean.charCodeAt(i) < 256) {
        out.push(clean.charCodeAt(i));
      } else {
        for (const b of new TextEncoder().encode(clean[i])) out.push(b);
      }
    }
    bytes = new Uint8Array(out);
  } else {
    bytes = new TextEncoder().encode(body);
  }
  return decodeCharset(bytes, charset);
}

function splitMultipart(body, boundary) {
  const marker = "--" + boundary;
  const parts = [];
  let cur = null;
  for (const line of body.split(/\r?\n/)) {
    const t = line.trim();
    if (t === marker) {
      if (cur) parts.push(cur.join("\n"));
      cur = [];
    } else if (t === marker + "--") {
      if (cur) parts.push(cur.join("\n"));
      break;
    } else if (cur) cur.push(line);
  }
  return parts;
}

function pickBody(head, body, depth = 0) {
  const ct = getHeader(head, "Content-Type");
  const cte = getHeader(head, "Content-Transfer-Encoding");
  const bMatch = ct.match(/boundary\s*=\s*"?([^";\s]+)"?/i);
  if (bMatch && depth < 3) {
    let plain = "", html = "", other = "";
    for (const p of splitMultipart(body, bMatch[1])) {
      const s = p.indexOf("\r\n\r\n") >= 0 ? "\r\n\r\n" : "\n\n";
      const at = p.indexOf(s);
      const ph = at >= 0 ? p.slice(0, at) : "";
      const pb = at >= 0 ? p.slice(at + s.length) : "";
      if (/attachment/i.test(getHeader(ph, "Content-Disposition"))) continue;
      const pct = getHeader(ph, "Content-Type").toLowerCase();
      const res = pickBody(ph, pb, depth + 1);
      if (!res) continue;
      if (pct.includes("text/html")) html += res;
      else if (pct.includes("text/plain")) plain += (plain ? "\n" : "") + res;
      else other += (other ? "\n" : "") + res;
    }
    return plain || html || other;
  }
  const charset = (ct.match(/charset\s*=\s*"?([^";\s]+)"?/i) || [])[1] || "utf-8";
  return decodeBody(body, cte, charset);
}

function htmlToText(s) {
  return s.replace(/<(br|\/p|\/div|\/tr|tr)\b[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"').replace(/&#39;/gi, "'").replace(/&amp;/gi, "&")
    .replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}

function parseEmail(bytes) {
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  const sep = text.indexOf("\r\n\r\n") >= 0 ? "\r\n\r\n" : "\n\n";
  const cut = text.indexOf(sep);
  const head = cut >= 0 ? text.slice(0, cut) : "";
  const body = cut >= 0 ? text.slice(cut + sep.length) : text;

  const subject = getHeader(head, "Subject").replace(/[\r\n]+/g, " ");
  const fromRaw = getHeader(head, "From");
  const fromMatch = fromRaw.match(/<([^>]+@[^>]+)>/) || fromRaw.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  const from = fromMatch ? fromMatch[1].toLowerCase() : fromRaw.slice(0, 120);

  let out = pickBody(head, body);
  if (/<html|<body|<div|<p\b|<br/i.test(out)) out = htmlToText(out);
  return { subject: subject.slice(0, 300) || "(无主题)", from: from.slice(0, 200) || "unknown", body: out.slice(0, 30000), rawText: text.slice(0, 100000) };
}

function page(domain) {
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>海硕邮局 · 邮箱</title><style>
*{box-sizing:border-box}body{margin:0;font:15px/1.6 system-ui,-apple-system,sans-serif;background:#f4f5f7;color:#1b1f24}
.hide{display:none!important}
#authWrap{max-width:420px;margin:0 auto;padding:36px 16px}
.logo{font-size:26px;font-weight:700;margin:0 0 4px}.logo span{color:#2563eb}
sub{color:#6b7280;font-size:13px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:20px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.03)}
label{display:block;font-size:13px;color:#4b5563;margin:10px 0 4px}
input,textarea{width:100%;padding:11px 12px;border:1px solid #d1d5db;border-radius:9px;font-size:15px;outline:none;font-family:inherit}
input:focus,textarea:focus{border-color:#2563eb}
button{padding:11px 16px;border:0;border-radius:9px;background:#2563eb;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button.full{width:100%;margin-top:14px}
button.ghost{background:#eef2ff;color:#1d4ed8;padding:8px 12px;font-size:13px}
button.danger{background:#fef2f2;color:#b91c1c;padding:8px 12px;font-size:13px}
.tabs{display:flex;gap:8px;margin-bottom:6px}.tabs button{background:#f3f4f6;color:#374151;flex:1}
.tabs button.on{background:#2563eb;color:#fff}
.tip{font-size:13px;color:#92400e;background:#fffbeb;border:1px solid #fde68a;padding:10px 12px;border-radius:9px;margin:16px 0}
#app{display:flex;min-height:100vh}
#side{width:240px;background:#14161c;color:#e5e7eb;padding:20px 14px;flex-shrink:0;display:flex;flex-direction:column;gap:4px}
#side .brand{font-size:20px;font-weight:700;padding:2px 10px 14px;color:#fff}
#side .brand span{color:#60a5fa}
#side .me{font-size:12px;color:#9ca3af;padding:0 10px 14px;word-break:break-all}
.nav{display:flex;align-items:center;gap:12px;padding:11px 12px;border-radius:9px;cursor:pointer;color:#d1d5db;font-size:15px}
.nav:hover{background:#1f222b}.nav.on{background:#262a35;color:#fff}
.nav .ico{width:20px;text-align:center}
#side .sp{flex:1}
#main{flex:1;min-width:0;display:flex;flex-direction:column}
#topbar{display:flex;align-items:center;gap:10px;padding:14px 16px;background:#fff;border-bottom:1px solid #e5e7eb;position:sticky;top:0;z-index:5}
#topbar h2{margin:0;font-size:17px;flex:1}
#menuBtn{display:none;background:#f3f4f6;color:#111827;padding:8px 12px}
#content{padding:14px 16px 60px;max-width:860px;width:100%;margin:0 auto}
.row{display:flex;gap:10px;align-items:flex-start;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:13px 14px;margin-bottom:10px;cursor:pointer}
.row:hover{border-color:#c7d2fe}
.row .body{flex:1;min-width:0}
.row .from{font-weight:600;word-break:break-all}
.row .subject{color:#374151;word-break:break-word}
.row .time{font-size:12px;color:#9ca3af;white-space:nowrap}
.star{font-size:19px;color:#d1d5db;cursor:pointer;padding:2px 4px;line-height:1}
.star.on{color:#f59e0b}
.empty{color:#9ca3af;text-align:center;padding:48px 0}
pre{white-space:pre-wrap;word-break:break-word;background:#f9fafb;border-radius:8px;padding:12px;font:14px/1.7 inherit;margin:12px 0 0}
.meta{font-size:13px;color:#6b7280;margin-top:4px;word-break:break-all}
.actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}
#scrim{display:none}
@media(max-width:720px){
  #side{position:fixed;left:0;top:0;bottom:0;z-index:20;transform:translateX(-100%);transition:transform .2s;width:72vw;max-width:300px}
  #side.open{transform:none;box-shadow:4px 0 24px rgba(0,0,0,.3)}
  #scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:15;opacity:0;pointer-events:none;transition:opacity .2s}
  #scrim.open{opacity:1;pointer-events:auto}
  #menuBtn{display:block}
}
</style></head><body>
<div id="authWrap">
  <h1 class="logo">📬 海硕<span>邮局</span></h1><sub>自建邮箱 · 域名：${esc(domain || "未设置")}</sub>
  <div id="warn" class="tip hide"></div>
  <div class="card">
    <div class="tabs"><button id="tabReg" class="on">注册邮箱</button><button id="tabLog">登录</button></div>
    <form id="regForm">
      <label>邮箱名（@${esc(domain || "你的域名")}）</label><input id="regName" placeholder="例如 alice" autocomplete="off" required>
      <label>密码（至少 6 位，请记住，无法找回）</label><input id="regPass" type="password" minlength="6" required>
      <label>邀请码</label><input id="regInvite" placeholder="请输入邀请码" autocomplete="off" required>
      <button type="submit" class="full">创建邮箱</button>
    </form>
    <form id="logForm" class="hide">
      <label>邮箱地址或邮箱名</label><input id="logName" placeholder="alice@${esc(domain || "你的域名")}" autocomplete="username" required>
      <label>密码</label><input id="logPass" type="password" autocomplete="current-password" required>
      <button type="submit" class="full">登录</button>
    </form>
  </div>
</div>
<div id="app" class="hide">
  <div id="scrim"></div>
  <aside id="side">
    <div class="brand">📬 海硕<span>邮局</span></div>
    <div class="me" id="meAddr"></div>
    <div class="nav on" data-view="inbox"><span class="ico">📥</span>收件箱</div>
    <div class="nav" data-view="sent"><span class="ico">✈️</span>已发送</div>
    <div class="nav" data-view="drafts"><span class="ico">📄</span>草稿箱</div>
    <div class="nav" data-view="starred"><span class="ico">⭐</span>星标邮件</div>
    <div class="nav" data-view="settings"><span class="ico">⚙️</span>个人设置</div>
    <div class="sp"></div>
    <div class="nav" id="logout"><span class="ico">🚪</span>退出登录</div>
  </aside>
  <div id="main">
    <div id="topbar"><button id="menuBtn">☰</button><h2 id="viewTitle">收件箱</h2><button class="ghost" id="composeBtn">✏️ 写草稿</button><button class="ghost" id="refreshBtn">刷新</button></div>
    <div id="content">
      <div id="warn2" class="tip hide"></div>
      <div id="listView"></div>
      <div id="detailView" class="hide"></div>
      <div id="draftView" class="hide">
        <div class="card">
          <label>收件人</label><input id="dTo" placeholder="someone@example.com" autocomplete="off">
          <label>主题</label><input id="dSubject" autocomplete="off">
          <label>正文</label><textarea id="dBody" rows="10"></textarea>
          <div class="tip">本站只能收信、不能发信，草稿会保存在草稿箱里。</div>
          <div class="actions"><button id="dSave">保存草稿</button><button class="danger hide" id="dDelete">删除草稿</button><button class="ghost" id="dBack">返回</button></div>
        </div>
      </div>
      <div id="settingsView" class="hide">
        <div class="card">
          <div><strong>邮箱地址</strong><div class="meta" id="setAddr"></div></div>
          <label>原密码</label><input id="oldPass" type="password" autocomplete="current-password">
          <label>新密码（至少 6 位）</label><input id="newPass" type="password" minlength="6" autocomplete="new-password">
          <button id="changePassBtn" class="full">修改密码</button>
        </div>
      </div>
    </div>
  </div>
</div>
<script>
const $ = id => document.getElementById(id);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
let domain = ${JSON.stringify(domain || "")}, current = null, view = 'inbox', draftId = null;
const TITLES = {inbox:'收件箱',sent:'已发送',drafts:'草稿箱',starred:'星标邮件',settings:'个人设置'};
function show(msg, isErr){ const w = current ? $('warn2') : $('warn'); w.textContent=msg; w.classList.remove('hide'); w.style.color=isErr?'#b91c1c':'#92400e'; setTimeout(()=>w.classList.add('hide'), 4000); }
async function api(path, data){
  const opt = data ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)} : {};
  const r = await fetch(path, opt); const j = await r.json();
  if(!r.ok) throw new Error(j.error || '请求失败'); return j;
}
function switchTab(reg){
  $('tabReg').classList.toggle('on',reg); $('tabLog').classList.toggle('on',!reg);
  $('regForm').classList.toggle('hide',!reg); $('logForm').classList.toggle('hide',reg);
}
$('tabReg').onclick=()=>switchTab(true); $('tabLog').onclick=()=>switchTab(false);
$('regForm').onsubmit=async e=>{e.preventDefault();try{
  const j=await api('/api/register',{name:$('regName').value.trim(),password:$('regPass').value,invite:$('regInvite').value.trim()});
  enterApp(j.address);
}catch(err){show(err.message,true)}};
$('logForm').onsubmit=async e=>{e.preventDefault();try{
  const j=await api('/api/login',{address:$('logName').value.trim(),password:$('logPass').value});
  enterApp(j.address);
}catch(err){show(err.message,true)}};
$('logout').onclick=async()=>{await api('/api/logout',{});location.reload()};
function enterApp(addr){
  current=addr; $('authWrap').classList.add('hide'); $('app').classList.remove('hide');
  $('meAddr').textContent=addr; $('setAddr').textContent=addr;
  setView('inbox');
}
function closeSide(){ $('side').classList.remove('open'); $('scrim').classList.remove('open'); }
$('menuBtn').onclick=()=>{ $('side').classList.add('open'); $('scrim').classList.add('open'); };
$('scrim').onclick=closeSide;
document.querySelectorAll('.nav[data-view]').forEach(el=>{ el.onclick=()=>{ setView(el.dataset.view); closeSide(); }; });
function setView(v){
  view=v; $('viewTitle').textContent=TITLES[v];
  document.querySelectorAll('.nav[data-view]').forEach(el=>el.classList.toggle('on',el.dataset.view===v));
  $('detailView').classList.add('hide'); $('draftView').classList.add('hide');
  $('settingsView').classList.toggle('hide', v!=='settings');
  $('listView').classList.toggle('hide', v==='settings');
  if(v==='inbox'||v==='starred') loadMessages(v==='starred');
  else if(v==='drafts') loadDrafts();
  else if(v==='sent') $('listView').innerHTML='<div class="empty">本站只能收信、不能发信<br>写好的内容请保存在草稿箱</div>';
}
$('refreshBtn').onclick=()=>setView(view);
function fmt(t){return new Date(t).toLocaleString('zh-CN',{hour12:false})}
async function loadMessages(onlyStarred){
  const j=await api('/api/messages'+(onlyStarred?'?starred=1':''));
  const box=$('listView');
  if(!j.messages.length){box.innerHTML='<div class="empty">'+(onlyStarred?'暂无星标邮件，点邮件右边的星星添加':'暂无邮件，把这个地址发给别人试试')+'</div>';return}
  box.innerHTML=j.messages.map(m=>'<div class="row" data-id="'+m.id+'"><div class="body"><div class="from">'+esc(m.from_address)+'</div><div class="subject">'+esc(m.subject)+'</div></div><div class="time">'+fmt(m.received_at)+'</div><div class="star'+(m.starred?' on':'')+'" data-star="'+m.id+'" data-on="'+(m.starred?1:0)+'">'+(m.starred?'★':'☆')+'</div></div>').join('');
  box.querySelectorAll('.row').forEach(el=>el.onclick=async e=>{
    if(e.target.dataset.star) return;
    const d=await api('/api/messages/'+el.dataset.id);
    $('listView').classList.add('hide');
    const dv=$('detailView'); dv.classList.remove('hide');
    dv.innerHTML='<div class="card"><strong>'+esc(d.subject)+'</strong><div class="meta">来自 '+esc(d.from)+' · '+fmt(d.received_at)+'</div><pre>'+esc(d.body)+'</pre><div class="actions"><button class="ghost" id="backBtn">返回</button></div></div>';
    $('backBtn').onclick=()=>{ dv.classList.add('hide'); $('listView').classList.remove('hide'); };
  });
  box.querySelectorAll('[data-star]').forEach(el=>el.onclick=async e=>{
    e.stopPropagation();
    const on = el.dataset.on==='1' ? 0 : 1;
    await api('/api/messages/'+el.dataset.star+'/star',{starred:on});
    loadMessages(onlyStarred);
  });
}
async function loadDrafts(){
  const j=await api('/api/drafts');
  const box=$('listView');
  if(!j.drafts.length){box.innerHTML='<div class="empty">暂无草稿，点右上角「写草稿」新建</div>';return}
  box.innerHTML=j.drafts.map(d=>'<div class="row" data-draft="'+d.id+'"><div class="body"><div class="from">'+esc(d.to_address||'(无收件人)')+'</div><div class="subject">'+esc(d.subject||'(无主题)')+'</div></div><div class="time">'+fmt(d.updated_at)+'</div></div>').join('');
  box.querySelectorAll('[data-draft]').forEach(el=>el.onclick=()=>{
    const d=j.drafts.find(x=>String(x.id)===el.dataset.draft);
    openDraft(d);
  });
}
function openDraft(d){
  draftId = d ? d.id : null;
  $('dTo').value = d ? d.to_address : '';
  $('dSubject').value = d ? d.subject : '';
  $('dBody').value = d ? d.body : '';
  $('dDelete').classList.toggle('hide', !d);
  $('listView').classList.add('hide'); $('detailView').classList.add('hide'); $('settingsView').classList.add('hide');
  $('draftView').classList.remove('hide');
  $('viewTitle').textContent = d ? '编辑草稿' : '写草稿';
}
$('composeBtn').onclick=()=>openDraft(null);
$('dBack').onclick=()=>setView('drafts');
$('dSave').onclick=async()=>{try{
  await api('/api/drafts',{id:draftId,to:$('dTo').value.trim(),subject:$('dSubject').value.trim(),body:$('dBody').value});
  show('草稿已保存'); setView('drafts');
}catch(err){show(err.message,true)}};
$('dDelete').onclick=async()=>{try{
  await api('/api/drafts/'+draftId+'/delete',{});
  show('草稿已删除'); setView('drafts');
}catch(err){show(err.message,true)}};
$('changePassBtn').onclick=async()=>{try{
  await api('/api/change-password',{oldPassword:$('oldPass').value,newPassword:$('newPass').value});
  $('oldPass').value=''; $('newPass').value=''; show('密码已修改');
}catch(err){show(err.message,true)}};
(async()=>{
  if(!domain){show('请先部署后在 Worker 的「变量」里设置 MAIL_DOMAIN 为你的域名，并把 Cloudflare Email Routing 的 Catch-all 指向本 Worker。',false)}
  try { const s=await api('/api/state'); domain=s.domain||domain; if(s.user) enterApp(s.user); }
  catch(err){show(err.message,true)}
  setInterval(()=>{ if(current && (view==='inbox'||view==='starred') && $('detailView').classList.contains('hide')) loadMessages(view==='starred').catch(()=>{}); }, 15000);
})();
</script></body></html>`;
}

export default {
  async fetch(request, env) {
    try { await ensureSchema(env); } catch (e) {
      return json({ error: "数据库初始化失败，请确认已绑定 D1 数据库：" + e.message }, 500);
    }
    const url = new URL(request.url);
    const path = url.pathname;
    const domain = getDomain(env, request);

    if (request.method === "GET" && path === "/") {
      return new Response(page(domain), { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    if (request.method === "GET" && path === "/api/state") {
      return json({ domain, user: await readSession(request, env) });
    }
    if (request.method === "POST" && path === "/api/register") {
      if (!domain) return json({ error: "尚未设置 MAIL_DOMAIN，请在 Cloudflare Worker 变量里填写你的域名" }, 400);
      let body;
      try { body = await request.json(); } catch { return json({ error: "请求格式错误" }, 400); }
      const name = String(body.name || "").trim().toLowerCase();
      const password = String(body.password || "");
      const inviteHash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(body.invite || "").trim().toUpperCase())))].map(b => b.toString(16).padStart(2, "0")).join("");
      if (inviteHash !== "513b04a862b7d9a952077a7dd4a58c866ceb61efe9a675964081f1a6a33a8656") return json({ error: "邀请码不正确" }, 403);
      if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(name)) return json({ error: "邮箱名需 3-32 位，字母/数字开头，只能用小写字母、数字、点、下划线、短横线" }, 400);
      if (password.length < 6 || password.length > 128) return json({ error: "密码长度需 6-128 位" }, 400);
      const address = name + "@" + domain;
      const exists = await env.DB.prepare("SELECT 1 FROM users WHERE address = ?").bind(address).first();
      if (exists) return json({ error: "该邮箱已被注册" }, 409);
      const salt = randomHex(16);
      const hash = await hashPassword(password, salt);
      await env.DB.prepare("INSERT INTO users (address, salt, hash, created_at) VALUES (?, ?, ?, ?)").bind(address, salt, hash, Date.now()).run();
      return json({ address }, 200, await makeSession(address, env));
    }
    if (request.method === "POST" && path === "/api/login") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "请求格式错误" }, 400); }
      let address = String(body.address || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (address && !address.includes("@") && domain) address += "@" + domain;
      const user = await env.DB.prepare("SELECT address, salt, hash FROM users WHERE address = ?").bind(address).first();
      if (!user) return json({ error: "邮箱或密码错误" }, 401);
      const hash = await hashPassword(password, user.salt);
      if (hash.length !== user.hash.length) return json({ error: "邮箱或密码错误" }, 401);
      let diff = 0;
      for (let i = 0; i < hash.length; i++) diff |= hash.charCodeAt(i) ^ user.hash.charCodeAt(i);
      if (diff !== 0) return json({ error: "邮箱或密码错误" }, 401);
      return json({ address }, 200, await makeSession(address, env));
    }
    if (request.method === "POST" && path === "/api/logout") {
      return json({ ok: true }, 200, "");
    }
    const me = await readSession(request, env);
    if (request.method === "GET" && path === "/api/last-raw") {
      if (!me) return json({ error: "请先登录" }, 401);
      const row = await env.DB.prepare("SELECT id, from_address, subject, raw FROM messages WHERE to_address = ? ORDER BY received_at DESC LIMIT 1").bind(me).first();
      return json({ id: row?.id || null, from: row?.from_address || "", subject: row?.subject || "", raw: (row?.raw || "").slice(0, 12000) });
    }
    if (request.method === "GET" && path === "/api/messages") {
      if (!me) return json({ error: "请先登录" }, 401);
      const onlyStarred = url.searchParams.get("starred") === "1";
      const sql = "SELECT id, from_address, subject, received_at, starred FROM messages WHERE to_address = ?" + (onlyStarred ? " AND starred = 1" : "") + " ORDER BY received_at DESC LIMIT 100";
      const { results } = await env.DB.prepare(sql).bind(me).all();
      return json({ messages: results || [] });
    }
    const starMatch = path.match(/^\/api\/messages\/(\d+)\/star$/);
    if (request.method === "POST" && starMatch) {
      if (!me) return json({ error: "请先登录" }, 401);
      let body;
      try { body = await request.json(); } catch { body = {}; }
      const starred = body.starred ? 1 : 0;
      const r = await env.DB.prepare("UPDATE messages SET starred = ? WHERE id = ? AND to_address = ?").bind(starred, Number(starMatch[1]), me).run();
      if (!r.meta || !r.meta.changes) return json({ error: "邮件不存在" }, 404);
      return json({ ok: true, starred });
    }
    if (request.method === "GET" && path === "/api/drafts") {
      if (!me) return json({ error: "请先登录" }, 401);
      const { results } = await env.DB.prepare("SELECT id, to_address, subject, body, updated_at FROM drafts WHERE owner = ? ORDER BY updated_at DESC LIMIT 100").bind(me).all();
      return json({ drafts: results || [] });
    }
    if (request.method === "POST" && path === "/api/drafts") {
      if (!me) return json({ error: "请先登录" }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ error: "请求格式错误" }, 400); }
      const to = String(body.to || "").slice(0, 200);
      const subject = String(body.subject || "").slice(0, 300);
      const text = String(body.body || "").slice(0, 30000);
      if (body.id) {
        const r = await env.DB.prepare("UPDATE drafts SET to_address = ?, subject = ?, body = ?, updated_at = ? WHERE id = ? AND owner = ?").bind(to, subject, text, Date.now(), Number(body.id), me).run();
        if (!r.meta || !r.meta.changes) return json({ error: "草稿不存在" }, 404);
        return json({ ok: true, id: Number(body.id) });
      }
      const r = await env.DB.prepare("INSERT INTO drafts (owner, to_address, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)").bind(me, to, subject, text, Date.now()).run();
      return json({ ok: true, id: r.meta ? r.meta.last_row_id : null });
    }
    const draftDel = path.match(/^\/api\/drafts\/(\d+)\/delete$/);
    if (request.method === "POST" && draftDel) {
      if (!me) return json({ error: "请先登录" }, 401);
      await env.DB.prepare("DELETE FROM drafts WHERE id = ? AND owner = ?").bind(Number(draftDel[1]), me).run();
      return json({ ok: true });
    }
    if (request.method === "POST" && path === "/api/change-password") {
      if (!me) return json({ error: "请先登录" }, 401);
      let body;
      try { body = await request.json(); } catch { return json({ error: "请求格式错误" }, 400); }
      const oldPass = String(body.oldPassword || "");
      const newPass = String(body.newPassword || "");
      if (newPass.length < 6 || newPass.length > 128) return json({ error: "新密码长度需 6-128 位" }, 400);
      const user = await env.DB.prepare("SELECT salt, hash FROM users WHERE address = ?").bind(me).first();
      if (!user) return json({ error: "用户不存在" }, 404);
      const hash = await hashPassword(oldPass, user.salt);
      if (hash !== user.hash) return json({ error: "原密码不正确" }, 401);
      const salt = randomHex(16);
      await env.DB.prepare("UPDATE users SET salt = ?, hash = ? WHERE address = ?").bind(salt, await hashPassword(newPass, salt), me).run();
      return json({ ok: true });
    }
    const m = path.match(/^\/api\/messages\/(\d+)$/);
    if (request.method === "GET" && m) {
      if (!me) return json({ error: "请先登录" }, 401);
      const row = await env.DB.prepare("SELECT id, from_address, subject, body, raw, received_at FROM messages WHERE id = ? AND to_address = ?").bind(Number(m[1]), me).first();
      if (!row) return json({ error: "邮件不存在" }, 404);
      let body = row.body;
      if (row.raw) {
        try { body = parseEmail(new TextEncoder().encode(row.raw)).body; } catch { /* keep stored body */ }
      }
      return json({ id: row.id, from: row.from_address, subject: row.subject, body, received_at: row.received_at });
    }
    return json({ error: "Not found" }, 404);
  },

  async email(message, env) {
    try { await ensureSchema(env); } catch { message.setReject("Mailbox temporarily unavailable"); return; }
    const to = String(message.to || "").trim().toLowerCase();
    const user = await env.DB.prepare("SELECT address FROM users WHERE address = ?").bind(to).first();
    if (!user) { message.setReject("Mailbox not registered"); return; }
    if (message.rawSize && message.rawSize > 1024 * 1024) { message.setReject("Message too large"); return; }
    try {
      const bytes = await new Response(message.raw).arrayBuffer();
      const parsed = parseEmail(new Uint8Array(bytes));
      await env.DB.prepare(
        "INSERT INTO messages (to_address, from_address, subject, body, raw, received_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).bind(to, parsed.from, parsed.subject, parsed.body, parsed.rawText, Date.now()).run();
    } catch (e) {
      message.setReject("Failed to process message");
    }
  }
};
