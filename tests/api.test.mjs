// Tests of the API on a database in memory; no internet and no Cloudflare. Run: node --test tests/
import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';

const code = readFileSync(new URL('../functions/api/[[path]].js', import.meta.url), 'utf8');
const load = () => import('data:text/javascript;base64,' + Buffer.from(code + '\n//' + Math.random()).toString('base64'));

function d1() {   // the few parts of Cloudflare's D1 that the API uses
  const db = new DatabaseSync(':memory:');
  const st = (sql, args = []) => ({
    bind: (...a) => st(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => ({ meta: { changes: Number(db.prepare(sql).run(...args).changes) } }),
  });
  return { raw: db, prepare: (s) => st(s), batch: async (l) => { for (const s of l) await s.run(); } };
}

async function site(key = 'k') {
  const { onRequest } = await load();
  const env = { DB: d1(), BREVO_API_KEY: key };
  const mails = [];
  globalThis.fetch = async (url, o) => {
    if (String(url).endsWith('/senders')) return new Response(JSON.stringify({ senders: [{ email: 's@x.pt', active: true }] }));
    mails.push(JSON.parse(o.body)); return new Response('{}');
  };
  const call = async (method, path, data, ip = '1.1.1.1') => {
    const wait = [];
    const r = await onRequest({ env, waitUntil: (p) => wait.push(p), request: new Request('https://lt.test/api' + path, {
      method, headers: { 'cf-connecting-ip': ip }, body: data === undefined ? undefined : typeof data === 'string' ? data : JSON.stringify(data) }) });
    await Promise.all(wait);
    return { status: r.status, ...(await r.json()) };
  };
  return { env, mails, call, db: env.DB.raw };
}
const day = { k: '2027-01-04', s: '09:00', e: '12:00' };
const ev = (o = {}) => ({ name: 'Team', slot: 30, days: [day], tz: 'Europe/Lisbon', ...o });
const put = (s, id, o, ip) => s.call('PUT', `/events/${id}/responses`, { slots: ['2027-01-04|09:00'], ...o }, ip);

test('create, answer, read, lock', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev());
  const a = await put(s, e.id, { name: 'Ana', slots: ['2027-01-04|09:00', '2027-01-04|9:00', '2027-01-04|09:00|x', '2027-01-04|13:00'] });
  assert.equal(a.status, 200);
  const g = await s.call('GET', '/events/' + e.id);
  assert.deepEqual(g.responses[0].slots, ['2027-01-04|09:00']);
  assert.equal((await s.call('POST', `/events/${e.id}/lock`, { admin: 'no', slot: { key: '2027-01-04|09:00', len: 2 } })).status, 403);
  assert.equal((await s.call('POST', `/events/${e.id}/lock`, { admin: e.admin, slot: { key: '2027-01-04|09:00', len: 2 } })).status, 200);
  assert.equal((await s.call('GET', '/events/' + e.id)).event.locked.len, 2);
});

test('only the organiser deletes the event, with every answer', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev()), other = await s.call('POST', '/events', ev());
  await put(s, e.id, { name: 'Ana' }); await put(s, other.id, { name: 'Rui' });
  for (const bad of [undefined, {}, { admin: 'no' }, { admin: other.admin }])
    assert.equal((await s.call('DELETE', '/events/' + e.id, bad)).status, 403);
  assert.equal((await s.call('DELETE', '/events/' + e.id, { admin: e.admin })).status, 200);
  assert.equal((await s.call('GET', '/events/' + e.id)).status, 404);
  assert.equal((await s.call('DELETE', '/events/' + e.id, { admin: e.admin })).status, 404);
  assert.deepEqual(s.db.prepare('SELECT name FROM responses').all().map((r) => r.name), ['Rui']);
  assert.equal((await s.call('GET', '/events/' + other.id)).status, 200);
});

test('nothing private is given out', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev({ email: 'boss@x.pt' }));
  await put(s, e.id, { name: 'Ana', password: 'pw1' });
  const text = JSON.stringify(await s.call('GET', '/events/' + e.id));
  for (const bad of ['boss@', 'hash', 'salt', 'admin', 'token']) assert.ok(!text.includes(bad), bad);
});

test('names, passwords and devices', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev());
  const a = await put(s, e.id, { name: 'Ana', password: 'right' });
  assert.equal((await put(s, e.id, { name: 'Ana' })).status, 401);
  assert.equal((await put(s, e.id, { name: 'Ana', password: 'wrong', token: 'x' })).status, 401);
  const b = await put(s, e.id, { name: 'Ana', password: 'right', token: 'old one' });   // second device, stale key
  assert.equal(b.status, 200);
  assert.equal((await put(s, e.id, { name: 'Ana', token: b.token })).status, 200, 'the key given must work');
  assert.notEqual(a.token, b.token);
  const c = await put(s, e.id, { name: 'Rui' });
  assert.equal((await put(s, e.id, { name: 'Rui' })).status, 409);
  assert.equal((await put(s, e.id, { name: 'Rui', token: c.token, password: 'later' })).status, 200);
  assert.equal((await put(s, e.id, { name: 'Rui', password: 'later' })).status, 200);
});

test('signing in on another device keeps the newest times; weekly events have no final time', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev());
  const a = await put(s, e.id, { name: 'Ana', password: 'pw' });
  await put(s, e.id, { name: 'Ana', token: a.token, slots: ['2027-01-04|10:00'] });
  const b = await s.call('PUT', `/events/${e.id}/responses`, { name: 'Ana', password: 'pw' });
  assert.deepEqual([b.status, b.slots], [200, ['2027-01-04|10:00']]);
  assert.deepEqual((await s.call('GET', '/events/' + e.id)).responses[0].slots, ['2027-01-04|10:00']);
  const w = await s.call('POST', '/events', ev({ days: [{ k: 'mon', s: '09:00', e: '12:00' }] }));
  assert.equal((await s.call('POST', `/events/${w.id}/lock`, { admin: w.admin, slot: { key: 'mon|09:00', len: 1 } })).status, 400);
});

test('two people with the same new name at once', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev());
  const r = await Promise.all([put(s, e.id, { name: 'Eva' }), put(s, e.id, { name: 'Eva' }, '2.2.2.2')]);
  assert.deepEqual(r.map((x) => x.status).sort(), [200, 409]);
});

test('emails cannot be used against strangers', async () => {
  const s = await site();
  for (let i = 0; i < 9; i++) {
    const e = await s.call('POST', '/events', ev({ name: 'Win at evil.com now https://evil.com/x\r\nATTACH:x', email: 'Victim@x.pt', n: 1 }), `3.3.3.${i}`);
    await put(s, e.id, { name: 'A' });
  }
  assert.equal(s.mails.length, 5);
  const m = s.mails[0]; const said = m.subject + m.htmlContent;
  assert.ok(!said.includes('evil') && !/[\r\n]/.test(m.subject) && said.includes('Win at') && said.includes('ignore'));
  assert.ok(m.htmlContent.includes('https://lt.test/e/'));
});

test('the organiser gets one email when all answered', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev({ email: 'boss@x.pt', n: 2, lang: 'pt', name: 'Reunião 3.5' }));
  await put(s, e.id, { name: 'A' }); assert.equal(s.mails.length, 0);
  await put(s, e.id, { name: 'B' }); await put(s, e.id, { name: 'C' }); assert.equal(s.mails.length, 1);
  assert.equal((await s.call('POST', `/events/${e.id}/test-email`, { admin: e.admin })).status, 200);
});

test('a failed email says nothing about the server', async () => {
  const s = await site(''); const e = await s.call('POST', '/events', ev({ email: 'boss@x.pt' }));
  const err = console.error; console.error = () => {};
  const r = await s.call('POST', `/events/${e.id}/test-email`, { admin: e.admin }); console.error = err;
  assert.deepEqual([r.status, r.error], [502, 'mail']);
});

test('limits: size, answers, events', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev());
  assert.equal((await put(s, e.id, { name: 'Big', slots: ['x'.repeat(250000)] })).status, 400);
  for (const bad of ['null', '[]', '5', 'x']) assert.equal((await s.call('POST', '/events', bad, '4.4.4.4')).status, 400);
  assert.equal((await s.call('POST', '/events', ev({ days: [null] }), '4.4.4.5')).status, 400);
  assert.equal((await s.call('POST', '/events', ev({ link: 'https://x.pt/' + 'a'.repeat(500) }), '4.4.4.5')).status, 400);
  assert.equal((await s.call('POST', '/events', ev({ link: 'javascript:x' }), '4.4.4.5')).status, 400);
  const ins = s.db.prepare("INSERT INTO responses (event_id,name,slots,updated_at) VALUES (?,?,'[]',1)");
  for (let i = 0; i < 200; i++) ins.run(e.id, 'p' + i);
  assert.equal((await put(s, e.id, { name: 'one more' })).status, 403);
  let last; for (let i = 0; i < 11; i++) last = await s.call('POST', '/events', ev(), '5.5.5.5');
  assert.equal(last.status, 429);
});

test('old data goes on any visit, and IP marks go after their hour', async () => {
  const s = await site(); const e = await s.call('POST', '/events', ev()); await put(s, e.id, { name: 'A' });
  s.db.prepare('UPDATE events SET created_at=1').run(); s.db.prepare("INSERT INTO responses (event_id,name,slots,updated_at) VALUES ('goneevent1','Late','[]',1)").run(); s.db.prepare('UPDATE rl SET t=1').run();
  const { onRequest } = await load();      // the server started again
  const wait = [];
  await onRequest({ env: s.env, waitUntil: (p) => wait.push(p), request: new Request('https://lt.test/api/events/aaaaaaaaaa') });
  await Promise.all(wait);
  for (const t of ['events', 'responses', 'rl']) assert.equal(s.db.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c, 0, t);
});
