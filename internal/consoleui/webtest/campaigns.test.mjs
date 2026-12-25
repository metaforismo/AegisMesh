// Campaigns: the list shows each one by its route and counts what the server
// counts; the page draws the shared route with every visit compared under it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, one, has, tag, h1, hrefs, settle, assertEvidence, visit, iso, missing, NOW, EVIL } from './screendom.mjs';

const P = await import('../static/assets/js/lib/playbook.js');
const { default: list } = await import('../static/assets/js/screens/campaigns.js');
const { default: page, sharedSteps } = await import('../static/assets/js/screens/campaign.js');
const { normalizeCampaign } = await import('../static/assets/js/lib/insight.js');

const ID = 'cmp_3f9a1c2b7d10';
const item = (o = {}) => ({ id: ID, label: EVIL, basis: ['same_step_sequence'], source_count: 3, sources: ['192.0.2.1', '192.0.2.2'], session_count: 3, first_seen: iso(NOW - 3600e3), last_seen: iso(NOW - 60e3), sensor_kinds: ['http', 'ssh'], rule_ids: ['LLM-001'], max_severity: 'high', stages: [], automation_counts: { likely_automated: 2, inconclusive: 1 }, ...o });
const steps = [{ index: 0, sensor_kind: 'http', shape: EVIL, stage: 'discovery', sessions: 3 }, { index: 1, sensor_kind: 'ssh', shape: 'auth password', stage: 'credential_access', sessions: 3 }, { index: 2, sensor_kind: 'http', shape: 'GET /b', stage: '', sessions: 1 }];
const marks = [[0, 1, 2], [0, 1], [0, 1]].map((m, k) => m.map((index) => ({ index, offset_ms: index * 1000 * (k + 1) })));
const sessions = marks.map((step_marks, k) => visit(k + 1, { source: k ? `192.0.2.${k}` : EVIL, step_marks }));
const DETAIL = { ...item(), steps, sessions, caveats: ['Shared behaviour does not prove a shared operator.'], event_ids_sample: [] };
const show = async (screen, c) => { const root = doc.createElement('div'); await screen.render(root, c); await settle(); return root; };

test('campaigns: the title is the server’s count, never the number of rows it sent', async () => {
  const items = [item(), item({ id: 'cmp_aaaaaaaaaaaa', first_seen: iso(NOW - 5 * 86400e3) })];
  const root = await show(list, ctx({ campaigns: async () => ({ items, total_campaigns: 128, truncated: true, scanned_sessions: 4096, generated_at: iso(NOW) }), campaign: async () => DETAIL }));
  assert.equal(h1(root), '128 campaigns, at least 1 first seen in the last day');
  assert.match(one(root, has('page-head__lead')).textContent, /not proof of one operator\. 2 campaigns listed\./);
  assert.equal(all(root, has('crow')).length, 2);
  assert.equal(all(root, has('rglyph')).length, 2, 'each drawn from its own steps');
  assertEvidence(root);
  assert.match(root.textContent, /Compared|4,096 visits from the newest events/);
  assert.equal(P.campaignsAnswer({ items }).title, '2 campaigns, 1 first seen in the last day', 'an older server has no total');
  assert.equal(P.campaignsAnswer({ items: [item()], total_campaigns: 1 }).title, '1 campaign, first seen in the last day');
});

test('campaigns: a route that does not load leaves the row; empty and older servers say so', async () => {
  const root = await show(list, ctx({ campaigns: async () => ({ items: [item()] }), campaign: missing }));
  assert.equal(all(root, has('crow')).length, 1);
  assert.equal(all(root, has('rglyph')).length, 0);
  assert.equal(h1(await show(list, ctx({ campaigns: async () => ({ items: [], total_campaigns: 0 }) }))), 'No campaigns yet');
  assert.match((await show(list, ctx({ campaigns: missing }))).textContent, /does not provide campaigns yet/);
  await assert.rejects(show(list, ctx({ campaigns: async () => { throw Object.assign(new Error('down'), { status: 503 }); } })));
});

test('campaign: the route on its surfaces, one row per visit, a gap where a step was skipped', async () => {
  const c = ctx({ campaign: async () => DETAIL }, { params: { id: ID } });
  const root = await show(page, c);
  assert.equal(h1(root), '3 sources took the same 2 steps', 'only what every visit took is called shared');
  assert.deepEqual(c.titles, [EVIL]);
  const rows = all(root, has('route__row'));
  assert.equal(rows.length, 3);
  assert.equal(rows.filter((r) => r.getAttribute('tabindex') === '0').length, 1, 'one tab stop');
  assert.match(rows[1].getAttribute('aria-label'), /2 of 3 steps, without step 3, in 2 s/);
  assert.equal(all(root, has('route__skip')).length, 2);
  assert.match(one(root, has('field__note')).textContent, /^1 of 3 took all 3 steps, in 2 s to 3 s\.$/);
  assertEvidence(root);
  assert.match(root.textContent, /not proof of a shared operator/);
  assert.match(root.textContent, /does not prove a shared operator/, 'the server’s caveat, in the panel');
  assert.equal(all(root, has('score__lane')).length, 3, 'the same as a table');
  assert.ok(all(root, tag('button')).some((b) => b.textContent === 'Open a case'));
  assert.ok(hrefs(root).includes(`#/sessions/${sessions[0].id}`));
  const time = all(root, (n) => n.tagName === 'button' && n.textContent === 'By time')[0];
  time.dispatch('click');
  assert.equal(all(root, has('route__skip')).length, 0, 'on a time scale a step not taken has no place');
  assert.equal(all(root, has('route__row')).length, 3);
});

test('campaign: a server without step marks draws the route and claims nothing about single visits', async () => {
  const bare = { ...DETAIL, sessions: sessions.map(({ step_marks, ...s }) => s), event_ids_sample: undefined };
  const root = await show(page, ctx({ campaign: async () => bare }, { params: { id: ID } }));
  assert.equal(all(root, has('route__row')).length, 0);
  assert.match(one(root, has('field__note')).textContent, /does not say which visit took which step/);
  assert.equal(all(root, (n) => n.tagName === 'button' && /investigation/.test(n.textContent)).length, 0);
  assert.match((await show(page, ctx({ campaign: missing }, { params: { id: ID } }))).textContent, /Campaign not found/);
  await assert.rejects(show(page, ctx({}, { params: { id: 'nope' } })));
});

test('playbook: lanes in one order, columns even, pace on a log scale, readings in words', () => {
  const c = normalizeCampaign(DETAIL);
  assert.deepEqual(P.routeKinds([{ kind: 'tcp' }, { kind: 'http' }, { kind: 'odd' }]), ['http', 'tcp', 'odd']);
  const L = P.routeLayout(c.steps, { total: 3, x0: 10, width: 300 });
  assert.deepEqual(L.stops.map((s) => s.x), [60, 160, 260]);
  assert.deepEqual(L.stops.map((s) => s.all), [true, true, false]);
  assert.equal(P.routeLayout([], { width: 100 }).height, 0);
  const S = P.paceScale(c.sessions, 3, { x0: 0, width: 600 });
  assert.equal(S.x(0), 0);
  assert.equal(S.x(S.far), 600);
  assert.equal(P.compareRows([{ step_marks: [{ index: 9, offset_ms: 1 }, { index: 0, offset_ms: 'x' }] }], 3, { xOf: () => 0 }).rows.length, 0, 'marks outside the route are dropped');
  assert.equal(P.readingsText({ possibly_ai_agent: 1, inconclusive: 4 }), '1 reads as a possible AI agent and 4 without a clear reading');
  assert.equal(P.readingsText({ inconclusive: 4 }), 'No clear reading');
  assert.equal(P.readingsText({}), '');
  assert.equal(sharedSteps({ fingerprint_steps: 8 }, c), 2, 'what the server counted for every visit');
  assert.equal(sharedSteps({ fingerprint_steps: 8 }, { ...c, steps: c.steps.map((s) => ({ ...s, sessions: null })) }), 8, 'without counts, what it compared');
});
