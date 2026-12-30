// CF Mailbox — 单文件 Cloudflare Workers 邮箱服务
// 零 npm 依赖 / 自动建表 / 自动生成签名密钥 / 支持注册、登录、收信、读信
// 部署后在 Cloudflare Email Routing 设置 Catch-all -> Send to a Worker 即可收信

const SEC_MS = 7 * 24 * 3600 * 1000;
let schemaReady = false;

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS users (address TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, to_address TEXT NOT NULL, from_address TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, raw TEXT NOT NULL, received_at INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_messages_to ON messages(to_address, received_at DESC)",
  "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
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
<title>CF Mailbox · 邮箱</title><style>
*{box-sizing:border-box}body{margin:0;font:15px/1.6 system-ui,-apple-system,sans-serif;background:#f6f7f9;color:#1b1f24}
.wrap{max-width:760px;margin:0 auto;padding:20px 16px 60px}
h1{font-size:22px;margin:0 0 4px}sub{color:#6b7280;font-size:13px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:20px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.03)}
label{display:block;font-size:13px;color:#4b5563;margin:10px 0 4px}
input{width:100%;padding:11px 12px;border:1px solid #d1d5db;border-radius:9px;font-size:15px;outline:none}
input:focus{border-color:#2563eb}button{width:100%;padding:11px;border:0;border-radius:9px;background:#2563eb;color:#fff;font-size:15px;font-weight:600;cursor:pointer;margin-top:14px}
button.ghost{background:#eef2ff;color:#1d4ed8;margin:0;padding:8px 12px;width:auto;font-size:13px}
.tabs{display:flex;gap:8px;margin-bottom:6px}.tabs button{margin:0;background:#f3f4f6;color:#374151;flex:1}
.tabs button.on{background:#2563eb;color:#fff}.hide{display:none}
.row{padding:12px 0;border-bottom:1px solid #f3f4f6;cursor:pointer}.row:last-child{border:0}
.top{display:flex;justify-content:space-between;gap:8px}.sub{color:#6b7280;font-size:12px;white-space:nowrap}
.subject{font-weight:600;margin-top:2px;word-break:break-word}.addr{color:#2563eb;font-weight:600}
pre{white-space:pre-wrap;word-break:break-word;background:#f9fafb;border-radius:8px;padding:12px;font:13px/1.6 inherit;margin:10px 0 0}
.tip{font-size:13px;color:#92400e;background:#fffbeb;border:1px solid #fde68a;padding:10px 12px;border-radius:9px}
.empty{color:#9ca3af;text-align:center;padding:24px 0}
</style></head><body><div class="wrap">
<h1>CF Mailbox</h1><sub>Cloudflare Workers 自建邮箱 · 域名：${esc(domain || "未设置")}</sub>
<div id="warn" class="card tip hide"></div>
<div id="auth" class="card">
  <div class="tabs"><button id="tabReg" class="on">注册邮箱</button><button id="tabLog">登录</button></div>
  <form id="regForm">
    <label>邮箱名（@${esc(domain || "你的域名")}）</label><input id="regName" placeholder="例如 alice" autocomplete="off" required>
    <label>密码（至少 6 位，请记住，无法找回）</label><input id="regPass" type="password" minlength="6" required>
    <label>邀请码</label><input id="regInvite" placeholder="请输入邀请码" autocomplete="off" required>
    <button type="submit">创建邮箱</button>
  </form>
  <form id="logForm" class="hide">
    <label>邮箱地址或邮箱名</label><input id="logName" placeholder="alice@${esc(domain || "你的域名")}" autocomplete="username" required>
    <label>密码</label><input id="logPass" type="password" autocomplete="current-password" required>
    <button type="submit">登录</button>
  </form>
</div>
<div id="inbox" class="hide">
  <div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
    <div><div class="addr" id="me"></div><sub id="count"></sub></div>
    <div style="display:flex;gap:8px"><button class="ghost" id="refresh">刷新</button><button class="ghost" id="logout">退出</button></div>
  </div>
  <div class="card"><div id="list" class="empty">暂无邮件</div></div>
  <div id="detail" class="card hide"><div class="top"><strong id="dSubject"></strong><button class="ghost" id="back">返回</button></div>
    <sub id="dMeta"></sub><pre id="dBody"></pre></div>
</div>
</div><script>
const $ = id => document.getElementById(id);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
let domain = ${JSON.stringify(domain || "")}, current = null;
function show(msg, isErr){ const w=$('warn'); w.textContent=msg; w.classList.remove('hide'); w.style.color=isErr?'#b91c1c':'#92400e'; }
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
  current=j.address; await loadInbox();
}catch(err){show(err.message,true)}};
$('logForm').onsubmit=async e=>{e.preventDefault();try{
  const j=await api('/api/login',{address:$('logName').value.trim(),password:$('logPass').value});
  current=j.address; await loadInbox();
}catch(err){show(err.message,true)}};
$('logout').onclick=async()=>{await api('/api/logout',{});current=null;location.reload()};
$('refresh').onclick=loadInbox;
$('back').onclick=()=>{$('detail').classList.add('hide');$('inbox').children[1].classList.remove('hide')};
function fmt(t){return new Date(t).toLocaleString('zh-CN',{hour12:false})}
async function loadInbox(){
  const j=await api('/api/messages');
  $('inbox').classList.remove('hide'); $('auth').classList.add('hide');
  $('me').textContent=current; $('count').textContent='共 '+j.messages.length+' 封邮件 · 每 15 秒自动刷新';
  const box=$('list'); box.classList.remove('empty');
  if(!j.messages.length){box.className='empty';box.textContent='暂无邮件，把这个地址发给别人试试';return}
  box.innerHTML=j.messages.map(m=>'<div class="row" data-id="'+m.id+'"><div class="top"><span class="subject">'+esc(m.subject)+'</span><span class="sub">'+fmt(m.received_at)+'</span></div><div class="sub">来自 '+esc(m.from_address)+'</div></div>').join('');
  box.querySelectorAll('.row').forEach(el=>el.onclick=async()=>{
    const d=await api('/api/messages/'+el.dataset.id);
    $('dSubject').textContent=d.subject; $('dMeta').textContent='来自 '+d.from+' · '+fmt(d.received_at);
    $('dBody').textContent=d.body; $('detail').classList.remove('hide'); $('inbox').children[1].classList.add('hide');
  });
}
(async()=>{
  if(!domain){show('请先部署后在 Worker 的「变量」里设置 MAIL_DOMAIN 为你的域名，并把 Cloudflare Email Routing 的 Catch-all 指向本 Worker。',false)}
  try { const s=await api('/api/state'); domain=s.domain||domain; if(s.user){current=s.user;await loadInbox();} }
  catch(err){show(err.message,true)}
  setInterval(()=>{ if(current) loadInbox().catch(()=>{}); }, 15000);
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
      const { results } = await env.DB.prepare("SELECT id, from_address, subject, received_at FROM messages WHERE to_address = ? ORDER BY received_at DESC LIMIT 100").bind(me).all();
      return json({ messages: results || [] });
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
