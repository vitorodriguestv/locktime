// LockTime API – Cloudflare Pages Function + D1. No accounts; data deleted after 30 days.
const DAY = 86400000;
const TTL = 30 * DAY;
let ready = false;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, days TEXT NOT NULL, slot INTEGER NOT NULL,
    tz TEXT NOT NULL, n INTEGER, email TEXT, lang TEXT, admin_hash TEXT NOT NULL,
    locked TEXT, notified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS responses (
    event_id TEXT NOT NULL, name TEXT NOT NULL, pw_hash TEXT, pw_salt TEXT, token_hash TEXT,
    tz TEXT, slots TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (event_id, name))`,
  `CREATE TABLE IF NOT EXISTS rl (k TEXT PRIMARY KEY, c INTEGER NOT NULL, t INTEGER NOT NULL)`,
];

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
const fail = (status, error) => json({ error }, status);

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rand = (len) => {
  const a = 'abcdefghijkmnpqrstuvwxyz23456789';
  const r = crypto.getRandomValues(new Uint8Array(len));
  return [...r].map((x) => a[x % a.length]).join('');
};
async function pbkdf2(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256);
  return hex(bits);
}

async function init(db) {
  if (ready) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  try { await db.prepare('ALTER TABLE events ADD COLUMN link TEXT').run(); } catch (e) { /* column exists */ }
  ready = true;
}

// Rate limit: hashed IP + time bucket; no raw IP stored.
async function limited(db, request, kind, max, windowMs) {
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  const bucket = Math.floor(Date.now() / windowMs);
  const k = kind + ':' + (await sha(ip + ':' + bucket)).slice(0, 24);
  await db.prepare('INSERT INTO rl (k,c,t) VALUES (?,1,?) ON CONFLICT(k) DO UPDATE SET c=c+1')
    .bind(k, Date.now()).run();
  const row = await db.prepare('SELECT c FROM rl WHERE k=?').bind(k).first();
  return row.c > max;
}

async function cleanup(db) {
  const cut = Date.now() - TTL;
  await db.batch([
    db.prepare('DELETE FROM responses WHERE event_id IN (SELECT id FROM events WHERE created_at < ?)').bind(cut),
    db.prepare('DELETE FROM events WHERE created_at < ?').bind(cut),
    db.prepare('DELETE FROM rl WHERE t < ?').bind(Date.now() - 2 * 3600000),
  ]);
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const WEEK = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
const toMin = (t) => {
  const m = /^(\d{1,2}):(\d{2})$/.exec(t || '');
  if (!m) return NaN;
  return +m[1] * 60 + +m[2];
};

function cleanDays(days, slot) {
  if (!Array.isArray(days) || days.length < 1 || days.length > 31) return null;
  const out = [];
  const seen = new Set();
  for (const d of days) {
    const k = String(d.k || '');
    if (!(DATE_RE.test(k) || WEEK.includes(k)) || seen.has(k)) return null;
    if (DATE_RE.test(k) && isNaN(Date.parse(k + 'T00:00:00Z'))) return null;
    const s = toMin(d.s), e = toMin(d.e);
    if (isNaN(s) || isNaN(e) || s < 0 || e > 1440 || e - s < slot || s % slot || e % slot) return null;
    seen.add(k);
    out.push({ k, s: d.s.padStart(5, '0'), e: e === 1440 ? '24:00' : d.e.padStart(5, '0') });
  }
  return out;
}

const validSlot = (days, slot, key) => {
  const [k, t] = String(key).split('|');
  const d = days.find((x) => x.k === k);
  if (!d) return false;
  const m = toMin(t);
  return !isNaN(m) && m >= toMin(d.s) && m < toMin(d.e) && m % slot === 0;
};

async function loadEvent(db, id) {
  const ev = await db.prepare('SELECT * FROM events WHERE id=?').bind(id).first();
  if (!ev) return null;
  if (ev.created_at < Date.now() - TTL) {
    await db.batch([
      db.prepare('DELETE FROM responses WHERE event_id=?').bind(id),
      db.prepare('DELETE FROM events WHERE id=?').bind(id),
    ]);
    return null;
  }
  ev.days = JSON.parse(ev.days);
  return ev;
}

// ---- email (Brevo) ----
let senderCache = null;
async function brevoSender(env) {
  if (senderCache) return senderCache;
  const r = await fetch('https://api.brevo.com/v3/senders', { headers: { 'api-key': env.BREVO_API_KEY } });
  if (!r.ok) throw new Error('brevo senders ' + r.status);
  const list = (await r.json()).senders || [];
  const s = list.find((x) => x.active) || list[0];
  if (!s) throw new Error('no brevo sender');
  senderCache = { name: 'LockTime', email: s.email };
  return senderCache;
}
async function sendMail(env, to, subject, html) {
  if (!env.BREVO_API_KEY) throw new Error('no BREVO_API_KEY');
  const sender = await brevoSender(env);
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': env.BREVO_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ sender, replyTo: { email: sender.email }, to: [{ email: to }], subject, htmlContent: html }),
  });
  if (!r.ok) throw new Error('brevo send ' + r.status + ' ' + (await r.text()).slice(0, 200));
}
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function mailText(lang, ev, origin, kind, count) {
  const url = `${origin}/e/${ev.id}`;
  const pt = lang === 'pt';
  if (kind === 'test')
    return [pt ? 'LockTime: email de teste' : 'LockTime: test email',
      `<p>${pt ? 'O envio de email funciona para o evento' : 'Email sending works for the event'} <b>${esc(ev.name)}</b>.</p><p><a href="${url}">${url}</a></p>`];
  return [pt ? `Todos responderam: ${ev.name}` : `Everyone answered: ${ev.name}`,
    `<p>${pt ? `Todos os ${count} convidados responderam em` : `All ${count} people have answered`} <b>${esc(ev.name)}</b>.</p>` +
    `<p>${pt ? 'Veja os melhores horários' : 'See the best times'}: <a href="${url}">${url}</a></p>`];
}

// ---- handlers ----
async function createEvent(db, request, env) {
  if (await limited(db, request, 'c', 10, 3600000)) return fail(429, 'rate');
  let b;
  try { b = await request.json(); } catch { return fail(400, 'bad json'); }
  const name = String(b.name || '').trim().slice(0, 80);
  const slot = [15, 30, 60, 90].includes(+b.slot) ? +b.slot : 30;
  const days = cleanDays(b.days, slot);
  if (!name || !days) return fail(400, 'invalid');
  let tz = String(b.tz || 'UTC').slice(0, 60);
  try { new Intl.DateTimeFormat('en', { timeZone: tz }); } catch { tz = 'UTC'; }
  let link = null;
  if (b.link) {
    try {
      const u = new URL(String(b.link).trim());
      if (u.protocol === 'https:' || u.protocol === 'http:') link = u.href.slice(0, 400);
      else return fail(400, 'link');
    } catch { return fail(400, 'link'); }
  }
  const n = b.n ? Math.min(200, Math.max(1, parseInt(b.n, 10) || 0)) || null : null;
  const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email || '') ? String(b.email).slice(0, 120) : null;
  const lang = b.lang === 'pt' ? 'pt' : 'en';
  const id = rand(10), admin = rand(24);
  await db.prepare('INSERT INTO events (id,name,days,slot,tz,n,email,lang,admin_hash,created_at,link) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
    .bind(id, name, JSON.stringify(days), slot, tz, n, email, lang, await sha(admin), Date.now(), link).run();
  return json({ id, admin });
}

async function getEvent(db, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const { results } = await db.prepare('SELECT name, pw_hash, tz, slots, updated_at FROM responses WHERE event_id=? ORDER BY updated_at').bind(id).all();
  return json({
    event: {
      id: ev.id, name: ev.name, days: ev.days, slot: ev.slot, tz: ev.tz, n: ev.n,
      hasEmail: !!ev.email, link: ev.link || null, lang: ev.lang, locked: ev.locked ? JSON.parse(ev.locked) : null, created_at: ev.created_at,
    },
    responses: results.map((r) => ({ name: r.name, tz: r.tz, slots: JSON.parse(r.slots), pw: !!r.pw_hash })),
  });
}

async function saveResponse(db, request, env, ctx, id) {
  if (await limited(db, request, 'r', 200, 3600000)) return fail(429, 'rate');
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  let b;
  try { b = await request.json(); } catch { return fail(400, 'bad json'); }
  const name = String(b.name || '').trim().slice(0, 40);
  if (!name) return fail(400, 'name');
  const slots = [...new Set((Array.isArray(b.slots) ? b.slots : []).map(String))]
    .filter((k) => validSlot(ev.days, ev.slot, k)).slice(0, 3000);
  const row = await db.prepare('SELECT * FROM responses WHERE event_id=? AND name=?').bind(id, name).first();
  const pw = String(b.password || '').slice(0, 100);
  let pw_hash = null, pw_salt = null, token_hash = null;
  const token = b.token ? String(b.token) : '';
  if (row) {
    const tokOk = token && row.token_hash && (await sha(token)) === row.token_hash;
    if (!tokOk && row.pw_hash) {
      if (!pw) return fail(401, 'password');
      if ((await pbkdf2(pw, row.pw_salt)) !== row.pw_hash) return fail(401, 'password');
    } else if (!tokOk && !row.pw_hash && row.token_hash) {
      // Name taken by someone on another device, no password set.
      return fail(409, 'taken');
    }
    pw_hash = row.pw_hash; pw_salt = row.pw_salt; token_hash = row.token_hash;
  }
  if (!row && pw) { pw_salt = rand(16); pw_hash = await pbkdf2(pw, pw_salt); }
  if (row && !row.pw_hash && pw && (await sha(token)) === row.token_hash) { pw_salt = rand(16); pw_hash = await pbkdf2(pw, pw_salt); }
  let newToken = token;
  if (!token_hash || !token) { newToken = rand(24); token_hash = await sha(newToken); }
  await db.prepare(`INSERT INTO responses (event_id,name,pw_hash,pw_salt,token_hash,tz,slots,updated_at) VALUES (?,?,?,?,?,?,?,?)
    ON CONFLICT(event_id,name) DO UPDATE SET pw_hash=excluded.pw_hash, pw_salt=excluded.pw_salt, token_hash=excluded.token_hash,
    tz=excluded.tz, slots=excluded.slots, updated_at=excluded.updated_at`)
    .bind(id, name, pw_hash, pw_salt, token_hash, String(b.tz || '').slice(0, 60), JSON.stringify(slots), Date.now()).run();

  // "All answered" email, once.
  if (ev.n && ev.email && !ev.notified) {
    const c = await db.prepare('SELECT COUNT(*) AS c FROM responses WHERE event_id=?').bind(id).first();
    if (c.c >= ev.n) {
      const up = await db.prepare('UPDATE events SET notified=1 WHERE id=? AND notified=0').bind(id).run();
      if (up.meta.changes === 1) {
        const [subject, html] = mailText(ev.lang, ev, new URL(request.url).origin, 'done', c.c);
        ctx.waitUntil(sendMail(env, ev.email, subject, html).catch(async () => {
          await db.prepare('UPDATE events SET notified=0 WHERE id=?').bind(id).run();
        }));
      }
    }
  }
  return json({ ok: true, token: newToken });
}

async function adminCheck(ev, admin) {
  return admin && (await sha(String(admin))) === ev.admin_hash;
}

async function lockEvent(db, request, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = await request.json().catch(() => ({}));
  if (!(await adminCheck(ev, b.admin))) return fail(403, 'admin');
  let value = null;
  if (b.slot) {
    const len = Math.max(1, Math.min(48, parseInt(b.slot.len, 10) || 1));
    if (!validSlot(ev.days, ev.slot, b.slot.key)) return fail(400, 'slot');
    value = JSON.stringify({ key: b.slot.key, len });
  }
  await db.prepare('UPDATE events SET locked=? WHERE id=?').bind(value, id).run();
  return json({ ok: true });
}

async function testMail(db, request, env, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = await request.json().catch(() => ({}));
  if (!(await adminCheck(ev, b.admin))) return fail(403, 'admin');
  if (!ev.email) return fail(400, 'no email');
  if (await limited(db, request, 'm', 5, 3600000)) return fail(429, 'rate');
  const [subject, html] = mailText(ev.lang, ev, new URL(request.url).origin, 'test', 0);
  try { await sendMail(env, ev.email, subject, html); } catch (e) { return fail(502, String(e.message || e)); }
  return json({ ok: true });
}

export async function onRequest(ctx) {
  const { request, env } = ctx;
  const db = env.DB;
  if (!db) return fail(500, 'no database binding');
  try {
    await init(db);
    const url = new URL(request.url);
    const parts = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
    const m = request.method;
    if (parts[0] !== 'events') return fail(404, 'not found');
    if (parts.length === 1 && m === 'POST') {
      ctx.waitUntil(cleanup(db));
      return await createEvent(db, request, env);
    }
    const id = parts[1];
    if (!/^[a-z0-9]{10}$/.test(id || '')) return fail(404, 'not found');
    if (parts.length === 2 && m === 'GET') return await getEvent(db, id);
    if (parts[2] === 'responses' && m === 'PUT') return await saveResponse(db, request, env, ctx, id);
    if (parts[2] === 'lock' && m === 'POST') return await lockEvent(db, request, id);
    if (parts[2] === 'test-email' && m === 'POST') return await testMail(db, request, env, id);
    return fail(404, 'not found');
  } catch (e) {
    return fail(500, 'server error');
  }
}
