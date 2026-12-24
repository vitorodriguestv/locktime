// LockTime API – Cloudflare Pages Function + D1. No accounts; data deleted after 30 days.
const DAY = 86400000;
const TTL = 30 * DAY;
const MAX_BODY = 200000;      // characters; the largest honest answer is far below this
const MAX_ANSWERS = 200;      // per event
let ready = false;
let lastCleanup = 0;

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

// One line of text: no line breaks, control or text-direction characters (they could forge lines in a calendar file).
const line = (s, max) => String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]+/g, ' ').trim().slice(0, max).trim();

// The request's JSON object, or null when it is too big or not an object.
async function body(request) {
  if (+(request.headers.get('content-length') || 0) > MAX_BODY) return null;
  const s = await request.text();
  if (s.length > MAX_BODY) return null;
  try { const b = JSON.parse(s); return b && typeof b === 'object' && !Array.isArray(b) ? b : null; } catch { return null; }
}

async function init(db) {
  if (ready) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  try { await db.prepare('ALTER TABLE events ADD COLUMN link TEXT').run(); } catch (e) { /* column exists */ }
  ready = true;
}

// Counts one use of `what` in the current time window; true when there were more than max. `t` = when the row can go.
async function over(db, env, kind, what, max, windowMs) {
  const bucket = Math.floor(Date.now() / windowMs);
  // The email key is only on the server, never in the database: without it nobody can work out the IP or address again.
  const k = kind + ':' + (await sha([env.BREVO_API_KEY || '', what, bucket].join('|'))).slice(0, 24);
  const row = await db.prepare('INSERT INTO rl (k,c,t) VALUES (?,1,?) ON CONFLICT(k) DO UPDATE SET c=c+1 RETURNING c')
    .bind(k, (bucket + 1) * windowMs).first();
  return row.c > max;
}
const limited = (db, env, request, kind, max, windowMs) =>
  over(db, env, kind, request.headers.get('cf-connecting-ip') || 'local', max, windowMs);

async function cleanup(db) {
  const cut = Date.now() - TTL;
  await db.batch([
    db.prepare('DELETE FROM responses WHERE event_id IN (SELECT id FROM events WHERE created_at < ?)').bind(cut),
    db.prepare('DELETE FROM events WHERE created_at < ?').bind(cut),
    // An answer that arrived in the same moment its event was deleted.
    db.prepare('DELETE FROM responses WHERE event_id NOT IN (SELECT id FROM events)'),
    db.prepare('DELETE FROM rl WHERE t < ?').bind(Date.now()),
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
    if (!d || typeof d !== 'object') return null;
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
  return /^\d{2}:\d{2}$/.test(t || '') && key === k + '|' + t && !isNaN(m) && m >= toMin(d.s) && m < toMin(d.e) && m % slot === 0;
};

const removeEvent = (db, id) => db.batch([
  db.prepare('DELETE FROM responses WHERE event_id=?').bind(id),
  db.prepare('DELETE FROM events WHERE id=?').bind(id),
]);

async function loadEvent(db, id) {
  const ev = await db.prepare('SELECT * FROM events WHERE id=?').bind(id).first();
  if (!ev) return null;
  if (ev.created_at < Date.now() - TTL) {
    await removeEvent(db, id);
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
  // Anyone can type any address: nobody gets more than 5 emails a day, and LockTime sends at most 200 a day.
  if (await over(env.DB, env, 'e', to.toLowerCase(), 5, DAY) || await over(env.DB, env, 'g', 'all', 200, DAY)) throw new Error('mail limit');
  const sender = await brevoSender(env);
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': env.BREVO_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ sender, replyTo: { email: sender.email }, to: [{ email: to }], subject, htmlContent: html }),
  });
  if (!r.ok) throw new Error('brevo send ' + r.status + ' ' + (await r.text()).slice(0, 200));
}
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
// The event's name in an email, without anything a mail program turns into a link: a stranger may have written it.
const mailName = (s) => String(s).replace(/\S*(?:[:/@\\]|\.(?=\S))\S*/g, '…');
function mailText(lang, ev, origin, kind, count) {
  const url = `${origin}/e/${ev.id}`;
  const pt = lang === 'pt';
  const name = mailName(ev.name);
  const why = `<p style="color:#777">${pt ? 'Recebe este email porque este endereço foi escrito como organizador no LockTime. Se não foi você, ignore-o.' : 'You get this email because this address was entered as the organiser on LockTime. If that was not you, ignore it.'}</p>`;
  if (kind === 'test')
    return [pt ? 'LockTime: email de teste' : 'LockTime: test email',
      `<p>${pt ? 'O envio de email funciona para o evento' : 'Email sending works for the event'} <b>${esc(name)}</b>.</p><p><a href="${url}">${url}</a></p>` + why];
  return [pt ? `Todos responderam: ${name}` : `Everyone answered: ${name}`,
    `<p>${pt ? `Todos os ${count} convidados responderam em` : `All ${count} people have answered`} <b>${esc(name)}</b>.</p>` +
    `<p>${pt ? 'Veja os melhores horários' : 'See the best times'}: <a href="${url}">${url}</a></p>` + why];
}

// ---- handlers ----
async function createEvent(db, request, env) {
  if (await limited(db, env, request, 'c', 10, 3600000)) return fail(429, 'rate');
  const b = await body(request);
  if (!b) return fail(400, 'bad json');
  const name = line(b.name, 80);
  const slot = [15, 30, 60, 90].includes(+b.slot) ? +b.slot : 30;
  const days = cleanDays(b.days, slot);
  if (!name || !days) return fail(400, 'invalid');
  let tz = String(b.tz || 'UTC').slice(0, 60);
  try { new Intl.DateTimeFormat('en', { timeZone: tz }); } catch { tz = 'UTC'; }
  let link = null;
  if (b.link) {
    try {
      const u = new URL(String(b.link).trim());
      if (u.protocol === 'https:' || u.protocol === 'http:') {
        if (u.href.length > 400) return fail(400, 'link');  // a cut link would not work
        link = u.href;
      } else return fail(400, 'link');
    } catch { return fail(400, 'link'); }
  }
  const n = b.n ? Math.min(200, Math.max(1, parseInt(b.n, 10) || 0)) || null : null;
  const mail = String(b.email || '').trim();
  const email = mail.length <= 120 && /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/.test(mail) ? mail : null;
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
  if (await limited(db, env, request, 'r', 200, 3600000)) return fail(429, 'rate');
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = await body(request);
  if (!b) return fail(400, 'bad json');
  const name = line(b.name, 40);
  if (!name) return fail(400, 'name');
  let slots = [...new Set((Array.isArray(b.slots) ? b.slots : []).map(String))]
    .filter((k) => validSlot(ev.days, ev.slot, k)).slice(0, 3000);
  const row = await db.prepare('SELECT * FROM responses WHERE event_id=? AND name=?').bind(id, name).first();
  const pw = String(b.password || '').slice(0, 100);
  let pw_hash = null, pw_salt = null, token_hash = null, tokOk = false;
  const token = b.token ? String(b.token) : '';
  if (row) {
    tokOk = !!token && row.token_hash && (await sha(token)) === row.token_hash;
    if (!tokOk && row.pw_hash) {
      if (!pw) return fail(401, 'password');
      if ((await pbkdf2(pw, row.pw_salt)) !== row.pw_hash) return fail(401, 'password');
    } else if (!tokOk && !row.pw_hash && row.token_hash) {
      // Name taken by someone on another device, no password set.
      return fail(409, 'taken');
    }
    if (!Array.isArray(b.slots)) slots = JSON.parse(row.slots);  // only signing in: the saved times stay
    pw_hash = row.pw_hash; pw_salt = row.pw_salt; token_hash = row.token_hash;
  } else {
    const c = await db.prepare('SELECT COUNT(*) AS c FROM responses WHERE event_id=?').bind(id).first();
    if (c.c >= MAX_ANSWERS) return fail(403, 'full');
  }
  if (!row && pw) { pw_salt = rand(16); pw_hash = await pbkdf2(pw, pw_salt); }
  if (tokOk && !row.pw_hash && pw) { pw_salt = rand(16); pw_hash = await pbkdf2(pw, pw_salt); }
  let newToken = token;
  // A new answer, or the password was typed on another device.
  if (!tokOk) { newToken = rand(24); token_hash = await sha(newToken); }
  const tz = line(b.tz, 60), now = Date.now(), slotsText = JSON.stringify(slots);
  // Two people may send the same new name at the same moment: the first keeps it.
  const done = row
    ? await db.prepare('UPDATE responses SET pw_hash=?, pw_salt=?, token_hash=?, tz=?, slots=?, updated_at=? WHERE event_id=? AND name=?')
      .bind(pw_hash, pw_salt, token_hash, tz, slotsText, now, id, name).run()
    : await db.prepare('INSERT INTO responses (event_id,name,pw_hash,pw_salt,token_hash,tz,slots,updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(event_id,name) DO NOTHING')
      .bind(id, name, pw_hash, pw_salt, token_hash, tz, slotsText, now).run();
  if (done.meta.changes !== 1) return fail(409, 'taken');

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
  return json({ ok: true, token: newToken, slots });
}

async function adminCheck(ev, admin) {
  return admin && (await sha(String(admin))) === ev.admin_hash;
}

async function lockEvent(db, request, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = (await body(request)) || {};
  if (!(await adminCheck(ev, b.admin))) return fail(403, 'admin');
  let value = null;
  if (b.slot) {
    const len = Math.max(1, Math.min(96, parseInt(b.slot.len, 10) || 1));
    if (!validSlot(ev.days, ev.slot, b.slot.key) || !DATE_RE.test(b.slot.key.split('|')[0])) return fail(400, 'slot');
    value = JSON.stringify({ key: b.slot.key, len });
  }
  await db.prepare('UPDATE events SET locked=? WHERE id=?').bind(value, id).run();
  return json({ ok: true });
}

// The organiser removes the event and every answer at once.
async function deleteEvent(db, request, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = (await body(request)) || {};
  if (!(await adminCheck(ev, b.admin))) return fail(403, 'admin');
  await removeEvent(db, id);
  return json({ ok: true });
}

async function testMail(db, request, env, id) {
  const ev = await loadEvent(db, id);
  if (!ev) return fail(404, 'not found');
  const b = (await body(request)) || {};
  if (!(await adminCheck(ev, b.admin))) return fail(403, 'admin');
  if (!ev.email) return fail(400, 'no email');
  if (await limited(db, env, request, 'm', 5, 3600000)) return fail(429, 'rate');
  const [subject, html] = mailText(ev.lang, ev, new URL(request.url).origin, 'test', 0);
  try { await sendMail(env, ev.email, subject, html); } catch (e) { console.error('test email', e); return fail(502, 'mail'); }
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
    if (Date.now() - lastCleanup > 3600000) {  // any visit removes what is older than 30 days, not only a new event
      lastCleanup = Date.now();
      ctx.waitUntil(cleanup(db).catch((e) => console.error('cleanup', e)));
    }
    if (parts.length === 1 && m === 'POST') {
      return await createEvent(db, request, env);
    }
    const id = parts[1];
    if (!/^[a-z0-9]{10}$/.test(id || '')) return fail(404, 'not found');
    if (parts.length === 2 && m === 'GET') return await getEvent(db, id);
    if (parts.length === 2 && m === 'DELETE') return await deleteEvent(db, request, id);
    if (parts[2] === 'responses' && m === 'PUT') return await saveResponse(db, request, env, ctx, id);
    if (parts[2] === 'lock' && m === 'POST') return await lockEvent(db, request, id);
    if (parts[2] === 'test-email' && m === 'POST') return await testMail(db, request, env, id);
    return fail(404, 'not found');
  } catch (e) {
    console.error('api', e);
    return fail(500, 'server error');
  }
}
