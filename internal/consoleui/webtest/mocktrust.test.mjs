// The mock's answers a second operator acts on (contract r12): one number of
// visitors per window, what a download would hold, what a deletion destroys,
// and nothing of it from an older server.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startMock } from './mockproc.mjs';

async function client(token, ...args) {
  const base = await startMock(...args);
  const login = await fetch(`${base}/api/v1/session`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ token }) });
  const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
  const csrf = (await login.json()).csrf_token;
  return async (path, method = 'GET', body) => {
    const r = await fetch(`${base}/api/v1${path}`, { method, headers: { Cookie: cookie, Origin: base, 'X-AegisMesh-CSRF': csrf, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body) });
    const text = await r.text();
    return { status: r.status, headers: r.headers, body: /json/.test(r.headers.get('content-type') || '') && text ? JSON.parse(text) : text };
  };
}
const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);

test('trust: a window has one number of visitors, on every page and in the address file', async () => {
  const get = await client('dev-analyst', '--readable', 'short');
  for (const w of ['24h', '7d']) {
    const ov = (await get(`/overview?window=${w}`)).body;
    const n = ov.visitors.total;
    assert.equal(sum(ov.visitors.by_severity), n);
    assert.equal((await get(`/digest?window=${w}`)).body.visitors.total, n);
    assert.equal((await get(`/sources?window=${w}`)).body.visitors.total, n);
    const g = (await get(`/visit-groups?window=${w}`)).body;
    assert.equal(g.window_visitors.total, n);
    for (const x of g.groups) if (x.whole_window) assert.ok(x.whole_window.visitors >= x.visitors, x.code);
    const plan = (await get(`/export/plan?window=${w}`)).body;
    const list = await get(`/export/indicators?window=${w}&format=txt`);
    assert.equal(Number(list.headers.get('x-aegismesh-indicators')), plan.addresses.included);
    assert.equal(list.body.split('\n').filter((l) => l && !l.startsWith('#')).length, plan.addresses.included, 'the file holds what was announced');
    assert.equal(plan.addresses.source_keys, plan.addresses.included + plan.addresses.not_global + plan.addresses.not_an_address);
  }
  const canary = (await get('/visit-groups?window=7d')).body.groups.find((x) => x.code === 'canary_touched');
  assert.equal(canary.whole_window, null, 'a summary does not know who called a tool');
});

test('trust: an export takes the filters of the visit list', async () => {
  const get = await client('dev-analyst');
  const all = (await get('/export/plan?window=24h')).body;
  const some = (await get('/export/plan?window=24h&severity=critical')).body;
  assert.ok(some.events.total > 0 && some.events.total < all.events.total);
  assert.match(some.scope, /with severity critical$/);
  assert.equal((await get('/export/plan?window=24h&severity=loud')).status, 400);
  assert.equal((await get('/export/plan?source=x&severity=critical')).status, 400, 'filters narrow a window only');
});

test('trust: the visit and the campaign name what was used and what is shared by whom', async () => {
  const get = await client('dev-analyst');
  const v = (await get('/sessions?window=7d&group=planted_credential_returned')).body.sessions[0];
  const d = (await get(`/sessions/${v.id}`)).body;
  assert.deepEqual(d.planted_credential_ids, ['planted-key']);
  assert.ok(d.timeline.some((e) => e.planted_ids?.includes('planted-key')));
  assert.equal(d.locality, 'internet');
  const c = (await get('/campaigns')).body.items[0];
  const camp = (await get(`/campaigns/${c.id}`)).body;
  for (const x of camp.shared.rule_ids) assert.ok(x.sessions <= camp.session_count && x.sources <= camp.source_count);
  assert.ok(camp.steps.every((s) => s.sessions_unknown === 0));
});

test('trust: a case knows its visit; deleting says what is destroyed and leaves its origin in the trail', async () => {
  const get = await client('dev-admin');
  const v = (await get('/sessions?window=24h')).body.sessions[0];
  const made = (await get(`/sessions/${v.id}/investigation`, 'POST', { title: 'Synthetic' })).body;
  assert.deepEqual([made.visit.id, made.visit.source], [v.id, v.source]);
  assert.match(made.next_steps[0].text, /^Search your own firewall/);
  const marks = (await get('/sessions?window=24h')).body.cases;
  assert.ok(marks[v.source].some((x) => x.id === made.id));
  const check = (await get(`/investigations/${made.id}/deletion`)).body;
  assert.equal(check.also_elsewhere + check.only_here + check.unconfirmed, check.kept_events);
  await get(`/investigations/${made.id}/archive`, 'POST');
  assert.equal((await get(`/investigations/${made.id}`, 'DELETE')).status, 200);
  const rec = (await get('/audit?action=investigation.delete')).body.records[0];
  assert.equal(rec.label, 'Deleted a case for good');
  assert.ok(rec.detail.includes(`origin=session:${v.id}`) && !rec.detail.includes('Synthetic') && !rec.detail.includes(v.source));
});

test('trust: a role without cases gets null, one that may not delete is refused, an older server has none of it', async () => {
  const viewer = await client('dev-viewer');
  const body = (await viewer('/sessions?window=24h')).body;
  assert.ok('cases' in body);
  const inv = (await viewer('/investigations')).body.investigations[0];
  assert.equal((await viewer(`/investigations/${inv.id}/deletion`)).status, 403);
  const old = await client('dev-admin', '--round12', 'off');
  const ov = (await old('/overview?window=24h')).body;
  assert.equal(ov.visitors, undefined);
  assert.equal((await old('/export/plan?window=24h')).status, 404);
  assert.equal((await old(`/investigations/${inv.id}/deletion`)).status, 404);
  assert.equal((await old('/audit')).body.records[0].label, undefined);
  assert.equal((await old('/sessions?window=24h')).body.cases, undefined);
});
