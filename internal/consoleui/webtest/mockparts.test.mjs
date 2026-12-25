// The mock's answers to a third operator (contract r12, third part): every
// number a page opens is the number of the list it opens, a file says which
// of two things it holds, and an older server has none of it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startMock } from './mockproc.mjs';

async function client(token, ...args) {
  const base = await startMock(...args);
  const sign = async (t) => fetch(`${base}/api/v1/session`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ token: t }) });
  const login = await sign(token);
  const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
  const csrf = (await login.json()).csrf_token;
  const call = async (path, method = 'GET', body, opts = {}) => {
    const r = await fetch(`${base}/api/v1${path}`, { method, headers: { Cookie: cookie, Origin: base, 'X-AegisMesh-CSRF': csrf, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body), ...opts });
    if (opts.signal && r.ok) return { status: r.status };
    const text = await r.text();
    return { status: r.status, headers: r.headers, body: /json/.test(r.headers.get('content-type') || '') && text ? JSON.parse(text) : text };
  };
  return { call, sign };
}
const allVisits = async (call, q = '') => { const out = []; let c = ''; do { const b = (await call(`/sessions?window=7d&limit=100${q}${c ? `&cursor=${encodeURIComponent(c)}` : ''}`)).body; out.push(...b.sessions); c = b.next_cursor || ''; } while (c); return out; };

test('parts: a reading counted in the digest is the total of the list filtered by it; signals are part of the severities', async () => {
  const { call } = await client('dev-viewer');
  for (const w of ['24h', '7d']) {
    const d = (await call(`/digest?window=${w}`)).body;
    for (const [r, n] of Object.entries(d.readings)) assert.equal((await call(`/sessions?window=${w}&reading=${r}&limit=1`)).body.total_matched, n, `${w} ${r}`);
    assert.equal(d.sessions_consistent_with_automation, d.readings.likely_automated);
    const ov = (await call(`/overview?window=${w}`)).body;
    for (const [k, n] of Object.entries(ov.signals_by_severity)) assert.ok(n <= ov.by_severity[k], k);
    assert.equal(ov.signals_by_severity.none, 0, 'every signal has a severity');
  }
});

test('parts: a visit of two clients comes in parts, contains a campaign it is no member of, and becomes a case that counts apart', async () => {
  const { call } = await client('dev-admin');
  const list = await allVisits(call);
  const mixed = list.filter((s) => s.client_changes);
  assert.equal(mixed.length, 1);
  const d = (await call(`/sessions/${mixed[0].id}`)).body;
  assert.deepEqual(d.parts.map((p) => p.client), ['scanner', 'langchain']);
  assert.deepEqual([d.actor.mixed, d.parts[0].gap_before_ms, d.parts_truncated], [true, null, false]);
  assert.ok(d.parts[1].gap_before_ms > 300e3);
  assert.notEqual(d.parts[0].reading.assessment, d.parts[1].reading.assessment);
  assert.equal(d.campaign_id, null);
  assert.equal(d.contained_campaigns.length, 1);
  assert.equal((await call(`/campaigns/${d.contained_campaigns[0].id}`)).status, 200);
  for (const s of list) assert.ok(!s.contained_campaigns.some((c) => c.id === s.campaign_id), 'a member does not contain its own');
  const inv = (await call(`/sessions/${d.id}/investigation`, 'POST', {})).body;
  const full = (await call(`/investigations/${inv.id}`)).body;
  const row = (await call('/investigations')).body.investigations.find((x) => x.id === inv.id);
  const del = (await call(`/investigations/${inv.id}/deletion`)).body;
  for (const x of [full.summary, full.visit, row, del]) assert.deepEqual([x.visitor_events, x.tool_signals], [18, 1]);
  assert.equal(full.visit.reading.mixed, true);
  assert.match(full.title, /18 events and 1 signal of AegisMesh/);
  await call(`/investigations/${inv.id}`, 'PATCH', { status: 'closed' });
  assert.ok((await call('/audit?limit=20')).body.records.some((r) => r.detail === 'fields=status status=closed status_was=open'));
});

test('parts: the same filter gives two files, each with a name of its own', async () => {
  const { call } = await client('dev-analyst');
  const q = '/export/plan?window=7d&severity=high';
  const [one, two] = [(await call(`${q}&include=visits`)).body, (await call(`${q}&include=visitors`)).body];
  assert.deepEqual([one.include, two.include], ['visits', 'visitors']);
  assert.ok(two.events.total > one.events.total, 'the visitors did more than those visits');
  assert.equal(two.addresses.included, one.addresses.included, 'the same visitors');
  assert.notEqual(one.scope, two.scope);
  for (const [plan, inc] of [[one, 'visits'], [two, 'visitors']]) {
    const f = plan.events.files.find((x) => x.format === 'cef');
    const r = await call(`/export/events?window=7d&severity=high&include=${inc}&format=cef`);
    assert.ok(r.headers.get('content-disposition').includes(`"${f.name}"`), 'the name that was announced');
    assert.equal(r.body.trim().split('\n').length, plan.events.total);
  }
  assert.equal((await call(q)).body.include, 'visits');
  assert.equal((await call('/export/plan?window=7d')).body.include, '');
  assert.equal((await call('/export/plan?window=7d&include=visits')).status, 400);
});

test('parts: an address that never came, a refused key and a ninth stream each say why', async () => {
  const { call, sign } = await client('dev-admin');
  const never = await call('/sources/8.8.8.8');
  assert.equal(never.status, 404);
  assert.ok(Date.parse(never.body.not_seen_since) < Date.now());
  assert.equal((await call('/sources/not-an-address')).body.not_seen_since, null);
  const made = (await call('/me/keys', 'POST', { label: 'x', expires_in_days: 7 })).body;
  await call(`/me/keys/${made.key.id}`, 'DELETE');
  assert.equal((await sign(made.token)).status, 401);
  const rec = (await call('/audit?limit=5')).body.records.find((r) => r.action === 'session.login_failed');
  assert.deepEqual([rec.target, rec.detail.split(' ')[0]], [made.key.id, 'reason=key_revoked']);
  assert.ok(!JSON.stringify(rec).includes(made.token));
  const stop = new AbortController();
  const got = [];
  for (let i = 0; i < 9; i++) got.push(await call('/events/stream', 'GET', null, { signal: stop.signal }));
  stop.abort();
  assert.deepEqual(got.map((x) => x.status), [...Array(8).fill(200), 429]);
  assert.match(got[8].body.error.message, /^you already have 8 event streams/);
  assert.equal(got[8].headers.get('retry-after'), '30');
});

test('parts: an older server has none of it', async () => {
  const { call } = await client('dev-admin', '--round13', 'off');
  const [s] = (await call('/sessions?window=7d&limit=1')).body.sessions;
  for (const k of ['client_changes', 'contained_campaigns']) assert.ok(!(k in s), k);
  assert.ok(!('readings' in (await call('/digest')).body));
  assert.ok(!('signals_by_severity' in (await call('/overview')).body));
  assert.ok(!('active_keys' in (await call('/me/keys')).body));
  assert.ok(!('not_seen_since' in (await call('/sources/8.8.8.8')).body));
  assert.equal((await call('/export/plan?window=24h&severity=high&include=visitors')).status, 400);
  assert.ok((await call('/notifications?limit=50')).body.items.every((x) => !('check_status' in x)));
});
