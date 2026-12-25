// The mock against round 11 of the contract. The console was once judged on a
// mock that hid real problems, so the shapes and the agreements between
// endpoints are checked here, over HTTP.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SERVER = fileURLToPath(new URL('../devserver/mock-server.mjs', import.meta.url));
const children = [];
after(() => children.forEach((c) => c.kill()));
let port = 28100 + (process.pid % 400);

async function start(token = 'dev-admin', ...args) {
  const base = `http://127.0.0.1:${++port}`;
  const child = spawn(process.execPath, [SERVER, '--port', String(port), ...args], { stdio: 'ignore' });
  children.push(child);
  for (let i = 0; i < 80; i++) { try { await fetch(`${base}/api/v1/meta`); break; } catch { await new Promise((r) => setTimeout(r, 50)); } }
  const as = async (t) => {
    const r = await fetch(`${base}/api/v1/session`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ token: t }) });
    const { csrf_token: csrf } = await r.json();
    const cookie = r.headers.getSetCookie()[0].split(';')[0];
    return async (path, { method = 'GET', body } = {}) => {
      const res = await fetch(`${base}/api/v1${path}`, { method, headers: { cookie, Origin: base, 'X-AegisMesh-CSRF': csrf, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body) });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* a file */ }
      return { status: res.status, headers: res.headers, json, text };
    };
  };
  return { as, get: await as(token) };
}

test('groups, the digest, filtered visits and the overview agree', async () => {
  const { get } = await start('dev-admin', '--scale', 'large');
  const g = (await get('/visit-groups?window=24h')).json;
  assert.ok(g.groups.length >= 4);
  const d = (await get('/digest?window=24h')).json;
  assert.deepEqual(d.visit_groups.groups.map((x) => [x.code, x.visitors, x.visits]), g.groups.map((x) => [x.code, x.visitors, x.visits]));
  for (const x of g.groups.slice(0, 5)) assert.equal((await get(`/sessions?window=24h&limit=1&group=${encodeURIComponent(x.code)}`)).json.total_matched, x.visits, x.code);
  const ov = (await get('/overview?window=24h')).json;
  assert.equal(ov.visitor_events + ov.tool_signals, ov.totals.events);
  // The overview reads everything, the digest the newest 8,192 events. When
  // that is less than the day, it says from when.
  assert.equal(d.window_coverage.status, 'partial');
  assert.equal(d.window_coverage.limited_by, 'analysis_sample');
  assert.ok(d.visitor_events < ov.visitor_events);
  assert.equal((await get('/sessions?group=nonsense')).status, 400);
  // Sources: ordered over all of them, and every page reached.
  const seen = [];
  let cursor = '';
  let first = null;
  do {
    const p = (await get(`/sources?window=24h&sort=severity&limit=200&cursor=${cursor}`)).json;
    first ||= p;
    seen.push(...p.sources);
    cursor = p.next_cursor;
  } while (cursor);
  assert.equal(seen.length, first.total);
  assert.equal(new Set(seen.map((s) => s.source)).size, first.total);
  const rank = ['', 'info', 'low', 'medium', 'high', 'critical'];
  assert.ok(seen.every((s, i) => !i || rank.indexOf(s.max_severity) <= rank.indexOf(seen[i - 1].max_severity)));
  assert.equal(seen.filter((s) => s.max_severity === 'critical').length, first.by_severity.critical);
});

test('cases: evidence states, the last copy, archive, restore and delete', async () => {
  const { get, as } = await start();
  const ana = await as('dev-analyst');
  const listed = (await get('/investigations')).json.investigations.find((i) => /MCP tool abuse/.test(i.title));
  assert.ok(Number.isInteger(listed.gone_events) && !('evidence' in listed));
  const one = async (who = get) => (await who(`/investigations/${listed.id}`)).json;
  const inv = await one();
  assert.deepEqual(inv.evidence.map((e) => e.event_id), inv.event_ids);
  assert.deepEqual([...new Set(inv.evidence.map((e) => e.state))].sort(), ['altered', 'gone', 'indexed', 'kept']);
  const n = inv.summary;
  assert.equal(n.kept_events + n.indexed_only_events + n.gone_events + n.altered_events, inv.event_ids.length);
  const by = (s) => inv.evidence.find((e) => e.state === s).event_id;
  const refused = await ana(`/investigations/${inv.id}/events/${by('altered')}`, { method: 'DELETE' });
  assert.deepEqual([refused.status, refused.json.error.code], [403, 'last_copy']);
  // Attaching again stores a copy: "only in memory" becomes "kept".
  await ana(`/investigations/${inv.id}/events/${by('indexed')}`, { method: 'PUT' });
  assert.equal((await one()).evidence.find((e) => e.event_id === by('indexed')).state, 'kept');
  assert.equal((await get(`/investigations/${inv.id}`, { method: 'DELETE' })).json.error.code, 'not_archived');
  assert.ok((await ana(`/investigations/${inv.id}/archive`, { method: 'POST' })).json.archived_at);
  assert.equal((await ana(`/investigations/${inv.id}/notes`, { method: 'POST', body: { text: 'x' } })).json.error.code, 'archived');
  assert.ok(!(await get('/investigations')).json.investigations.some((i) => i.id === inv.id));
  assert.ok((await get('/investigations?archived=true')).json.investigations.some((i) => i.id === inv.id));
  assert.equal((await ana(`/investigations/${inv.id}`, { method: 'DELETE' })).status, 403);
  const gone = (await get(`/investigations/${inv.id}`, { method: 'DELETE' })).json;
  assert.equal(gone.deleted, true);
  assert.equal(gone.released.events, inv.event_ids.length);
  assert.equal((await get(`/investigations/${inv.id}`)).status, 404);
});

test('a visit names its source’s other visits and the open cases; opening one shows up', async () => {
  const { get, as } = await start();
  const [ov, dg] = [(await get('/overview?window=24h')).json, (await get('/digest?window=24h')).json];
  assert.equal(ov.visitor_events, dg.visitor_events, 'the same day, read in full by both');
  const s = (await get('/sessions?window=7d&limit=1')).json.sessions[0];
  const d = (await get(`/sessions/${s.id}`)).json;
  assert.ok(Array.isArray(d.cases) && d.other_visits.visits.length === Math.min(10, d.other_visits.count));
  assert.ok(d.actor.basis.every((c) => d.actor.signals.some((x) => x.code === c && x.present)));
  assert.equal(d.actor.signals.length, 13);
  const made = (await get(`/sessions/${s.id}/investigation`, { method: 'POST', body: {} })).json;
  assert.ok((await get(`/sessions/${s.id}`)).json.cases.some((c) => c.id === made.id));
  assert.ok(made.evidence.every((e) => e.state === 'kept'));
  assert.ok((await (await as('dev-viewer'))(`/sessions/${s.id}`)).json.cases, 'a viewer reads cases');
});

test('older and short-memory servers can be played', async () => {
  const old = await start('dev-admin', '--round11', 'off');
  assert.equal((await old.get('/visit-groups')).status, 404);
  assert.equal((await old.get('/sessions?severity=high')).status, 400);
  assert.equal((await old.get('/sources?sort=severity')).status, 400);
  assert.ok(!('visitor_events' in (await old.get('/overview')).json));
  assert.ok(!('archived_at' in (await old.get('/investigations')).json.investigations[0]));
  const short = await start('dev-admin', '--readable', 'short', '--fleet', 'none');
  const ov = (await short.get('/overview?window=7d')).json;
  assert.equal(ov.window_coverage.status, 'partial');
  assert.ok(Date.parse(ov.window_coverage.oldest_readable) > Date.parse(ov.window_coverage.since));
});
