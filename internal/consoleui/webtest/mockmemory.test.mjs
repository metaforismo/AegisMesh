// The mock's memory of visitors answers like the server's (contract r12):
// counts that add up, addresses whose events are gone, and the same requests
// refused by an older server.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startMock } from './mockproc.mjs';

async function client(...args) {
  const base = await startMock(...args);
  const login = await fetch(`${base}/api/v1/session`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ token: 'dev-analyst' }) });
  const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
  return async (path) => { const r = await fetch(`${base}/api/v1${path}`, { headers: { Cookie: cookie } }); return { status: r.status, body: await r.json() }; };
}
const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);

test('memory: every count of visitors divides in three and adds up', async () => {
  const get = await client();
  const ov = (await get('/overview?window=24h')).body;
  assert.equal(sum(ov.sources_seen), ov.totals.sources);
  const g = (await get('/visit-groups?window=24h')).body;
  assert.equal(sum(g.seen), g.visitors);
  for (const x of g.groups) assert.equal(sum(x.seen), x.visitors, x.code);
  const s = (await get('/sources?window=24h&limit=200')).body;
  assert.equal(sum(s.by_seen), s.total);
  assert.ok(s.by_seen.before > 0 && s.by_seen.first_time > 0);
  const only = (await get('/sources?window=24h&seen=before&limit=200')).body;
  assert.equal(only.total, s.by_seen.before);
  assert.ok(only.sources.every((x) => x.seen === 'before' && x.memory.events >= x.events));
  const v = (await get('/sessions?window=24h&seen=first_time')).body;
  assert.ok(v.sessions.every((x) => x.visitor.seen === 'first_time' && x.visitor.earlier_visits === 0));
});

test('memory: an address and a campaign whose events are gone still answer', async () => {
  const get = await client();
  const r = (await get('/sources?scope=remembered&limit=200')).body;
  assert.equal(r.window_coverage, null);
  const gone = r.sources.find((x) => x.indexed_events === 0);
  const one = await get(`/sources/${gone.source}`);
  assert.equal(one.status, 200);
  assert.deepEqual([one.body.figures_from, one.body.events.length], ['memory', 0]);
  assert.ok(one.body.memory.visit_list.every((x) => x.session_id === null));
  const c = (await get('/campaigns')).body;
  assert.equal(c.total_remembered, c.remembered.length);
  const camp = (await get(`/campaigns/${c.remembered[0].id}`)).body;
  assert.deepEqual([camp.figures_from, camp.label, camp.steps.length], ['memory', '', 0]);
  assert.equal(camp.remembered_visits.length, camp.memory.visits);
});

test('memory: off says unknown everywhere, and an older server refuses the new filters', async () => {
  const off = await client('--memory', 'off');
  const s = (await off('/sources?window=24h')).body;
  assert.equal(s.visitor_memory.state, 'off');
  assert.ok(s.sources.every((x) => x.seen === 'unknown' && x.memory === null));
  const old = await client('--round12', 'off');
  assert.equal((await old('/overview?window=24h')).body.sources_seen, undefined);
  for (const q of ['/sources?window=24h&seen=before', '/sources?scope=remembered', '/sessions?window=24h&seen=before']) assert.equal((await old(q)).status, 400, q);
});
