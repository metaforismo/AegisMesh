// What a third operator met (contract r12, third part): one file mistaken for
// another, a visit of two clients read as one, a number that opened another
// number, a revoked key that ended nothing, an address that never came called
// old, signals counted as events, and a lost paragraph. Each test fails on
// the console as it was.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, has, tag, hrefs, settle, assertEvidence, event, visit, sid, iso, NOW, EVIL } from './screendom.mjs';
import { ApiError, createApi } from '../static/assets/js/lib/api.js';
import { visitParts, sessionLayout } from '../static/assets/js/lib/track.js';
import { readingOf, storyAnswer, fieldLead } from '../static/assets/js/lib/visit.js';
import { createLiveStream } from '../static/assets/js/lib/stream.js';
import { fileName } from '../static/assets/js/lib/download.js';
import { promptOf, sentParts } from '../static/assets/js/lib/sent.js';
import { normalizeNotification } from '../static/assets/js/lib/notify.js';
import { digestReadings, digestMarkdown } from '../static/assets/js/lib/catalogs.js';
import { caseTally, activityDetail } from '../static/assets/js/lib/workspace.js';
import { caseSummary } from '../static/assets/js/lib/summary.js';
import { otherActiveKeys } from '../static/assets/js/lib/settings.js';

const { downloadActions } = await import('../static/assets/js/ui/downloads.js');
const { mixedView, containedView } = await import('../static/assets/js/ui/visit.js');
const { openSummary } = await import('../static/assets/js/ui/summary.js');
const { revokeKeyFlow } = await import('../static/assets/js/screens/settings-account.js');
const { default: digestScreen } = await import('../static/assets/js/screens/digest.js');
const { default: sourceScreen } = await import('../static/assets/js/screens/source.js');
const { default: auditScreen } = await import('../static/assets/js/screens/audit.js');
const { default: caseScreen } = await import('../static/assets/js/screens/investigation.js');
const { renderEventDetail } = await import('../static/assets/js/screens/event.js');
const { crowdedWords } = await import('../static/assets/js/screens/events.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return root; };
const button = (root, text) => all(root, (n) => n.tagName === 'button' && n.textContent.startsWith(text))[0];
const noApi = new Proxy({}, { get: () => async () => { throw new ApiError(404, 'not_found', 'no route'); } });
async function withDialogs(run) {
  const dialogs = [];
  const was = doc.body.appendChild;
  doc.body.appendChild = function appendChild(n) { if (n.tagName === 'dialog') { n.showModal = () => { n.open = true; }; n.close = () => { n.open = false; n.dispatch('close'); }; dialogs.push(n); } return was.call(this, n); };
  try { await run(dialogs); } finally { doc.body.appendChild = was; }
}

// ---- One filter, two files -----------------------------------------------------------------

const planOf = (include, visitors) => ({
  include, scope: 'only the visits of the last 24h with group x', limits: { events_per_file: 16384, bytes_per_file: 67108864 },
  events: { total: visitors ? 1556 : 40, visitor_events: visitors ? 1223 : 36, tool_signals: visitors ? 333 : 4, period: { complete: true }, files: [{ format: 'cef', bytes: 100, fits: true, reason: '', name: `aegismesh-events-last-24h-group-x-${include}-cef.log` }] },
  addresses: { source_keys: 76, included: 75, files: [{ format: 'txt', bytes: 100, fits: true, reason: '', name: `aegismesh-addresses-last-24h-group-x-${include}.txt` }] },
});
test('download: a filter offers two things to take, asks the server for the one chosen, and counts it', async () => {
  const asked = [];
  const el = downloadActions(ctx({ exportPlan: async (s) => { asked.push(s); return planOf(s.include || 'visits', s.include === 'visitors'); }, exportEvents: async () => {}, exportIndicators: async () => {} }),
    { scope: { window: '24h' }, filters: { group: 'planted_credential_returned' }, found: 'The visits where it happened' });
  await settle();
  const radios = all(el, (n) => n.tagName === 'input' && n.getAttribute('type') === 'radio');
  assert.deepEqual(radios.map((r) => r.getAttribute('value')), ['visits', 'visitors']);
  assert.match(el.textContent, /The visits where it happened/);
  assert.match(el.textContent, /Everything these visitors did/);
  assert.match(el.textContent, /36 events from visitors and 4 signals/);
  radios[1].checked = true;
  radios[1].dispatch('change', { target: radios[1] });
  await settle();
  assert.deepEqual(asked, [{ window: '24h', group: 'planted_credential_returned' }, { window: '24h', group: 'planted_credential_returned', include: 'visitors' }]);
  assert.match(el.textContent, /1,223 events from visitors and 333 signals/);
  assert.doesNotMatch(el.textContent, /36 events from visitors/, 'nothing of the other choice stays');
});

test('download: a server that knows one reading of a filter gives no choice, and the panel says which it is', async () => {
  const old = planOf('', false);
  delete old.include; delete old.scope;
  const el = downloadActions(ctx({ exportPlan: async () => old, exportEvents: async () => {}, exportIndicators: async () => {} }), { scope: { window: '24h' }, filters: { group: 'x' }, found: 'The visits where it happened' });
  await settle();
  assert.equal(all(el, (n) => n.tagName === 'input').length, 0);
  // The planned name is used only when it is a plain name of ours.
  assert.equal(fileName('cef', 'aegismesh-events-last-24h-group-x-visitors-cef.log'), 'aegismesh-events-last-24h-group-x-visitors-cef.log');
  for (const bad of ['', '../../aegismesh-x.log', 'aegismesh-x.command', 'aegismesh-\u202egol.log', 'evil.log', null]) assert.equal(fileName('cef', bad), fileName('cef'));
  assert.match(el.textContent, /The visits where it happened, and nothing from the same visitors’ other visits/);
});

// ---- A visit of two clients ----------------------------------------------------------------

const at = (s) => iso(NOW - 3600e3 + s * 1000);
const steps = Array.from({ length: 20 }, (_, i) => event(i + 1, { source: '192.0.2.7', time: at(i < 10 ? i : 400 + i * 3), event_id: sid(i + 1) }));
const auto = { assessment: 'likely_automated', summary: 's', basis: ['regular_cadence'], mixed: false };
const MIXED = visit(7, {
  source: '192.0.2.7', first_seen: at(0), last_seen: at(457), duration_ms: 457e3, event_count: 20, timeline: steps, phases: [{ stage: 'discovery', first_seen: at(0), last_seen: at(457), event_ids: steps.map((e) => e.id) }], bounds: {}, client_changes: 1, parts_truncated: false,
  actor: { assessment: 'possibly_ai_agent', summary: 's', basis: ['agent_canary_followed'], signals: [], mixed: true },
  parts: [{ client: 'scanner', first_seen: at(0), last_seen: at(9), gap_before_ms: null, cadence: { median_gap_ms: 700, interactions: 10 }, reading: auto },
    { client: 'langchain', first_seen: at(430), last_seen: at(457), gap_before_ms: 421e3, cadence: { median_gap_ms: 3000, interactions: 10 }, reading: { ...auto, assessment: 'possibly_ai_agent' } }],
});
test('mixed visit: the parts start at their steps, the drawing marks the change, the title says how many clients', () => {
  const v = visitParts(MIXED);
  assert.deepEqual(v.parts.map((p) => [p.client, p.start, p.end]), [['scanner', 0, 9], ['langchain', 10, 19]]);
  const lay = sessionLayout(MIXED, { width: 900 });
  assert.equal(lay.changes.length, 1);
  assert.ok(lay.changes[0].x > lay.steps[9].x && lay.changes[0].x < lay.steps[10].x, 'between the last step of one and the first of the next');
  assert.deepEqual([...new Set(lay.segments.map((s) => s.part))], [0, 1], 'each part carries its own line');
  assert.match(storyAnswer(MIXED).map((s) => s.v).join(''), /, as 2 kinds of client$/);
  assert.match(readingOf(MIXED).short, /, mixed$/);
  const shown = doc.createElement('div'); shown.append(...mixedView(MIXED));
  assert.match(shown.textContent, /A mixed visit/);
  assert.match(shown.textContent, /look the same from here/, 'two tools of one person are not ruled out');
  assert.equal(all(shown, has('part')).length, 2);
});

test('mixed visit: one client, and a server that does not say, change nothing', () => {
  const plain = { ...MIXED, parts: [], client_changes: 0, actor: { ...MIXED.actor, mixed: false } };
  const { parts, client_changes: _c, ...older } = plain;
  for (const d of [plain, older]) {
    assert.equal(visitParts(d), null);
    assert.equal(mixedView(d), null);
    assert.equal(sessionLayout(d, { width: 900 }).changes.length, 0);
    assert.doesNotMatch(storyAnswer(d).map((s) => s.v).join(''), /kinds of client/);
  }
  assert.equal(visitParts({ ...MIXED, parts: [{ client: 1 }, null, 'x'] }), null, 'an unexpected shape is no part');
  const short = { ...MIXED, parts: [MIXED.parts[0], { ...MIXED.parts[1], reading: null }] };
  const shown = doc.createElement('div'); shown.append(...mixedView(short));
  assert.doesNotMatch(shown.textContent, /undefined|null|NaN/, 'a part too short to read says so');
});

test('contained campaign: said as containing its steps, never as being part of it', () => {
  const d = { ...MIXED, campaign_id: null, contained_campaigns: [{ id: 'cmp_0123456789ab', steps: 4, source_count: 6, first_seen: at(430) }] };
  const el = containedView(d);
  assert.match(el.textContent, /Contains the 4 steps of a campaign of 6 addresses, from step 11 at /);
  assert.doesNotMatch(el.textContent, /[Pp]art of/);
  assert.ok(hrefs(el).some((x) => x.includes('campaigns/cmp_0123456789ab')));
  assert.equal(containedView({ ...d, contained_campaigns: [] }), null);
  assert.equal(containedView({ ...d, contained_campaigns: undefined }), null);
  assert.equal(containedView({ ...d, contained_campaigns: [{ id: 'javascript:1', steps: 1 }] }), null);
});

// ---- A number opens the list it counts --------------------------------------------------------

test('digest: "automated" is the count of its filter and opens it; an older server’s count opens nothing', async () => {
  const d = { window: '24h', as_of: iso(NOW), totals: { events: 10 }, previous_totals: { events: 8 }, new_sources: 1, returning_sources: 1, top_rules: [], new_techniques: [], honeytoken_hits: 0, agent_canary_hits: 0, open_investigations: 0, dry_run_recommendations: 0, bounds: { index: {} }, limits: {},
    sessions_consistent_with_automation: 999, readings: { likely_automated: 242, possibly_ai_agent: 41, likely_human: 30, inconclusive: 131 } };
  const root = await show(digestScreen, ctx(new Proxy({ digest: async () => d }, { get: (t, k) => t[k] || noApi[k] }), { name: 'digest', query: {} }));
  assert.match(root.textContent, /242/);
  assert.doesNotMatch(root.textContent, /999/);
  for (const r of ['likely_automated', 'possibly_ai_agent', 'likely_human', 'inconclusive']) assert.ok(hrefs(root).some((x) => x.includes(`reading=${r}`) && x.includes('window=24h')), r);
  assert.match(digestMarkdown(d), /automated: 242/);
  assert.equal(digestReadings({ sessions_consistent_with_automation: 5 }), null);
  assert.equal(digestReadings({ readings: { likely_automated: '5' } }), null);
  const old = await show(digestScreen, ctx(new Proxy({ digest: async () => ({ ...d, readings: undefined, sessions_consistent_with_automation: 250 }) }, { get: (t, k) => t[k] || noApi[k] }), { name: 'digest', query: {} }));
  assert.match(old.textContent, /250/);
  assert.ok(!hrefs(old).some((x) => x.includes('reading=likely_automated')), 'its count is from another measure than the filter');
});

// ---- Keys ------------------------------------------------------------------------------------

const KEY = { id: 'key_1', label: 'siem pull', status: 'active' };
test('revoking a key: the others are counted at the click, and disabling the account is offered beside them', async () => {
  await withDialogs(async (dialogs) => {
    const did = [];
    const flow = revokeKeyFlow(KEY, { owner: 'review-colleague', readNow: async () => ({ active_keys: 3, keys: [KEY] }), revoke: async (id) => { did.push(id); return { active_keys_left: 2 }; }, after: async () => {}, disable: async () => did.push('disable') });
    await settle();
    assert.match(dialogs[0].textContent, /2 other keys of review-colleague still work/);
    assert.match(dialogs[0].textContent, /does not end the access/);
    assert.deepEqual(did, [], 'nothing before the answer');
    button(dialogs[0], 'Disable the account instead').dispatch('click');
    await flow; await settle();
    assert.deepEqual(did, ['disable'], 'the key is left alone');
  });
  await withDialogs(async (dialogs) => {
    revokeKeyFlow(KEY, { owner: 'ann', readNow: async () => { throw new ApiError(0, 'network', 'x'); }, revoke: async () => ({}), after: async () => {}, disable: async () => {} });
    await settle();
    assert.match(dialogs[0].textContent, /could not be checked whether ann has other keys/, 'not known is not none');
    dialogs[0].close();
  });
  assert.equal(otherActiveKeys({ active_keys: 1, items: [KEY] }, KEY), 0);
  assert.equal(otherActiveKeys({ items: [KEY, { id: 'key_2', status: 'active' }, { id: 'key_3', status: 'revoked' }] }, KEY), 1, 'an older server: what it listed');
  assert.equal(otherActiveKeys({}, KEY), null);
});

// ---- Never came is not aged out ------------------------------------------------------------------

test('address: one that never came says since when that is known; an older server’s 404 claims neither', async () => {
  const api = (body) => createApi({ fetchImpl: async () => new Response(JSON.stringify(body), { status: 404, headers: { 'Content-Type': 'application/json' } }) });
  const error = { code: 'not_found', message: 'm' };
  const err = await api({ error, not_seen_since: '2026-12-18T10:00:59Z' }).source('8.8.8.8').catch((e) => e);
  assert.equal(err.notSeenSince, '2026-12-18T10:00:59Z');
  assert.equal((await api({ error, not_seen_since: '<b>' }).source('8.8.8.8').catch((e) => e)).notSeenSince, '');
  const page = (e) => show(sourceScreen, ctx(new Proxy({ source: async () => { throw e; } }, { get: (t, k) => t[k] || noApi[k] }), { name: 'source', params: { source: '8.8.8.8' }, query: {} }));
  const never = await page(err);
  assert.match(never.textContent, /8\.8\.8\.8 was not seen since Dec 18/);
  assert.doesNotMatch(never.textContent, /aged out/);
  await assert.rejects(page(new ApiError(404, 'not_found', 'm')), { status: 404 }, 'the general answer for something not held');
});

// ---- Events and signals apart -----------------------------------------------------------------------

const INV = { id: 'inv_9', title: 'Two clients', status: 'open', priority: 'medium', created_at: iso(NOW - 5e3), updated_at: iso(NOW), created_by: 'ana', event_ids: Array.from({ length: 45 }, (_, i) => sid(i + 1)), event_count: 45, notes: [], events: [], activity: [],
  summary: { visitor_events: 40, tool_signals: 5, max_severity: 'critical', sources: 1, sensors: ['web'], first_seen: at(0), last_seen: at(400) } };
test('cases: 45 records are 40 events and 5 signals wherever they are counted', async () => {
  assert.equal(caseTally(INV), '40 events and 5 signals');
  assert.match(caseTally({ ...INV, summary: { visitor_events: 40, tool_signals: 2 } }), /and 3 that cannot be read$/);
  assert.equal(caseTally({ event_ids: INV.event_ids, event_count: 45 }), '45 events', 'an older server gives one number, and nothing is made up from it');
  assert.match(activityDetail(`attached 45 events from session ${sid(3)}`), /^45 from the visit, signals included$/);
  const text = caseSummary(INV);
  assert.match(text, /Evidence: 40 events.*and 5 signals AegisMesh wrote about them/);
  assert.doesNotMatch(text, /45 events/);
  assert.match(fieldLead({ visitors: { total: 1 }, by_severity: { critical: 206 }, signals_by_severity: { critical: 78 } }).flatMap((x) => x.segments || [x]).map((x) => x.v).join(''), /206 critical events, 78 of them signals/);
});

test('delete a case: the word "delete" is not enough, its title is', async () => {
  await withDialogs(async (dialogs) => {
    const sent = [];
    const inv = { ...INV, archived_at: iso(NOW), archived_by: 'ana' };
    const api = new Proxy({ investigation: async () => inv, investigationNow: async () => inv, investigationDeletion: async () => ({ id: inv.id, as_of: iso(NOW), notes: 1, events: 45, visitor_events: 40, tool_signals: 5, kept_events: 45, also_elsewhere: 45, only_here: 0, unconfirmed: 0, note: '' }), deleteInvestigation: async (id) => { sent.push(id); return {}; } }, { get: (t, k) => t[k] || noApi[k] });
    const root = await show(caseScreen, ctx(api, { params: { id: 'inv_9' } }));
    button(root, 'Delete for good').dispatch('click');
    await settle();
    const d = dialogs.at(-1);
    assert.match(d.textContent, /40 events and 5 signals/);
    const [input] = all(d, tag('input'));
    const [form] = all(d, tag('form'));
    const type = async (v) => { input.value = v; input.dispatch('input'); form.dispatch('submit', { preventDefault() {} }); await settle(); };
    await type('delete');
    assert.deepEqual(sent, []);
    await type('Two clients');
    assert.deepEqual(sent, ['inv_9']);
  });
});

// ---- What was typed, what was sent ------------------------------------------------------------------

test('short summary: leaving with an unsaved conclusion asks once; without one it just closes', async () => {
  await withDialogs(async (dialogs) => {
    openSummary({ compose: (c) => `${c}\nrest` });
    const [d] = dialogs;
    const [area] = all(d, tag('textarea'));
    area.value = 'It was our own scanner.';
    area.dispatch('input');
    button(d, 'Close').dispatch('click');
    assert.equal(d.open, true, 'still there');
    assert.match(d.textContent, /What you wrote is not saved anywhere yet/);
    assert.equal(area.value, 'It was our own scanner.');
    button(d, 'Close without it').dispatch('click');
    assert.equal(d.open, false);
    openSummary({ compose: (c) => c });
    button(dialogs[1], 'Close').dispatch('click');
    assert.equal(dialogs[1].open, false);
  });
});

test('event: the client’s name, the prompt and the arguments are shown as evidence, in Text nodes', async () => {
  const body = JSON.stringify({ model: 'm', messages: [{ role: 'system', content: 'be brief' }, { role: 'user', content: [{ type: 'text', text: EVIL }] }] });
  assert.equal(promptOf(body), `system: be brief\nuser: ${EVIL}`);
  for (const bad of ['{"messages":[', '7', '[]', '{"messages":7}', '{"messages":[null,3]}']) assert.equal(promptOf(bad).includes('null'), false);
  const env = { classification: 'interaction', observation: { user_agent: `langchain/0.3.7 ${EVIL}`, body_preview: body, args_preview: `{"path":"${EVIL}"}`, args_length: 9000 } };
  assert.deepEqual(sentParts(env).map((p) => p.key), ['client', 'prompt', 'arguments']);
  assert.match(sentParts(env)[2].note, /Cut/);
  assert.deepEqual(sentParts({ ...env, classification: 'correlation_signal' }), [], 'a signal was not sent by anybody');
  const e = event(1);
  const root = doc.createElement('div');
  await renderEventDetail(root, ctx(new Proxy({ event: async () => ({ summary: e, envelope: env, integrity: { verified: true }, findings: [], related: [], session_id: '', investigations: [] }) }, { get: (t, k) => t[k] || noApi[k] })), e.id);
  await settle();
  const sent = all(root, has('sent'))[0];
  assert.match(sent.textContent, /Called itself[^]*Prompt[^]*Tool arguments/);
  assertEvidence(sent);
});

// ---- Notices, the trail, live tabs ---------------------------------------------------------------------

test('inbox: a check that has recovered says so, one that has not does not', () => {
  const raw = { id: 'ntf_0123456789abcdef', kind: 'posture_attention', severity: 'medium', title: 'Posture check needs attention', summary: 's', created_at: iso(NOW), updated_at: iso(NOW), read: false, link: null, group_count: 1 };
  const passed = normalizeNotification({ ...raw, check_status: 'ok' });
  assert.deepEqual([passed.passed, passed.title], [true, 'Posture check asked for attention']);
  for (const now of [normalizeNotification({ ...raw, check_status: 'attention' }), normalizeNotification(raw)]) assert.deepEqual([now.passed, now.title], [false, raw.title]);
});

test('audit: a changed status says from what, a refused key says which and why, a case tells events from signals', async () => {
  const rec = (seq, o) => ({ seq, time: iso(NOW - seq * 1e3), actor: 'ada', role: 'admin', target: 'inv_3', outcome: 'ok', remote: '192.0.2.1', detail: '', hash: 'a'.repeat(64), prev_hash: '', label: '', ...o });
  const root = await show(auditScreen, ctx({ audit: async () => ({ records: [
    rec(3, { action: 'investigation.update', detail: 'fields=title,status status=closed status_was=open' }),
    rec(2, { action: 'session.login_failed', target: 'key_485d9c764c18', outcome: 'denied', actor: '', detail: 'reason=key_revoked account=acc_502b66a73f15b74d' }),
    rec(4, { action: 'account.update', target: 'acc_502b66a73f15b74d', detail: 'fields=status' }),
    rec(1, { action: 'investigation.delete', detail: `events=45 signals=5 kept_events=45 notes=1 origin=session:${sid(7)}` }),
  ], next_cursor: '' }) }));
  assert.match(root.textContent, /Now closed, was open\. Its title was changed/);
  assert.match(root.textContent, /The key had been revoked\. It belongs to this account/);
  assert.ok(hrefs(root).some((x) => x.endsWith('/acc_502b66a73f15b74d')));
  assert.match(root.textContent, /key_485d9c764c18/, 'which key it was');
  assert.match(root.textContent, /Changed: status\. The trail does not say to what\./);
  assert.match(root.textContent, /It held 40 events and 5 signals and 1 note/);
  assert.doesNotMatch(root.textContent, /45 events|,,/);
});

test('live tabs: the ninth is told why, waits minutes, and one that only lost its connection still retries fast', async () => {
  class FakeES { constructor() { FakeES.made.push(this); this.l = {}; } addEventListener(t, fn) { this.l[t] = fn; } emit(t) { this.l[t]?.({}); } close() {} }
  FakeES.made = [];
  const run = async (probe, opened = false) => {
    FakeES.made = [];
    const timers = []; const states = [];
    const s = createLiveStream({ EventSourceImpl: FakeES, checkSession: async () => true, probe, onState: (st, d) => states.push([st, d]), setTimer: (fn, ms) => { timers.push({ fn, ms }); return 1; }, clearTimer: () => {}, random: () => 1 });
    s.start();
    if (opened) FakeES.made[0].emit('open');
    for (let i = 0; i < 4; i++) { FakeES.made.at(-1).emit('error'); await settle(); if (i < 3) timers.at(-1).fn(); }
    return { waits: timers.map((t) => t.ms), last: states.at(-1) };
  };
  const full = await run(async () => ({ status: 429, mine: true, limit: 8 }));
  assert.deepEqual(full.waits, [60e3, 120e3, 300e3, 300e3]);
  assert.equal(full.last[0], 'crowded');
  assert.match(crowdedWords(full.last[1]), /You already have 8 pages open that follow events.*It tries again in 5 min/);
  assert.match(crowdedWords({ mine: false, limit: 16, delay: 60e3 }), /As many pages follow events as this console can serve/);
  assert.deepEqual((await run(async () => ({ status: 200 }))).waits, [1000, 2000, 4000, 8000]);
  assert.deepEqual((await run(async () => { throw new Error('down'); })).waits, [1000, 2000, 4000, 8000]);
  const api = createApi({ fetchImpl: async () => new Response(JSON.stringify({ error: { code: 'too_many_requests', message: 'you already have 8 event streams in progress; try again when one has finished' } }), { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '30' } }) });
  assert.deepEqual(await api.whyNoStream('/x'), { status: 429, mine: true, limit: 8 });
});

test('visit: closing an event returns the focus to the place it was opened from, in the drawing or in the list', async () => {
  const { default: sessionScreen } = await import('../static/assets/js/screens/session.js');
  globalThis.history ||= { back() {}, pushState() {}, replaceState() {} };
  const route = (query) => ({ name: 'session', path: 'sessions', params: { id: MIXED.id }, query });
  const root = doc.createElement('div');
  const c = ctx(new Proxy({ attackSession: async () => MIXED }, { get: (t, k) => t[k] || noApi[k] }), { params: { id: MIXED.id } });
  const res = await screenOf(sessionScreen, root, c, route({}));
  const drawn = all(root, has('visit__step'))[4];
  const listed = all(root, has('story__summary')).find((n) => String(n.getAttribute('data-key') || n.data?.key || n.getAttribute('href')).includes(steps[4].id));
  assert.ok(drawn && listed, 'both ways are on the page');
  for (const from of [drawn, listed]) {
    from.focus();
    res.update(route({ event: steps[4].id }));
    await settle();
    assert.notEqual(doc.activeElement, from, 'the panel has it');
    res.update(route({}));
    await settle();
    assert.equal(doc.activeElement, from);
  }
});
async function screenOf(screen, root, c, route) { c.route = route; const res = await screen.render(root, c); res?.mounted?.(); await settle(); return res; }

test('phones: the tag of an address wraps under it instead of covering it', async () => {
  const { readFile } = await import('node:fs/promises');
  const { rules } = await import('./cssrules.mjs');
  const css = await readFile(new URL('../static/assets/css/app.css', import.meta.url), 'utf8');
  const name = rules(css).filter((r) => r.selector === '.vrow__src .srcname' && !r.context.length).flatMap((r) => r.decls);
  assert.ok(name.some((d) => d.prop === 'flex-wrap' && d.value === 'wrap'));
});

test('texts: nothing the console, the guide or the site says still denies a signal its severity', async () => {
  const { readFile, readdir } = await import('node:fs/promises');
  const root = new URL('../../../', import.meta.url);
  const under = async (dir) => (await readdir(new URL(dir, root), { recursive: true })).filter((f) => /\.(js|html|css)$/.test(f)).map((f) => `${dir}${f}`);
  for (const f of [...await under('internal/consoleui/static/'), ...await under('site/'), 'docs/design-system.md', 'docs/architecture/console-api.md', 'scripts/landing-page/page.html']) {
    const text = await readFile(new URL(f, root), 'utf8');
    assert.doesNotMatch(text, /signals?\b[^.<]{0,60}\b(no|without( a| any)?|never( a| any)?) severit/i, f);
  }
});

test('the strip of earlier visits marks the days beside its ends, which a phone leaves out', async () => {
  const { historyStrip } = await import('../static/assets/js/ui/history.js');
  const start = '2026-12-18T10:00:00Z', end = Date.parse('2026-12-25T10:40:00Z');
  const strip = historyStrip([{ id: 'a', first_seen: '2026-12-20T10:00:00Z', last_seen: '2026-12-20T10:01:00Z', max_severity: 'low' }], { start, end });
  const labels = all(strip, (n) => n.tagName === 'text' && /^Dec/.test(n.textContent) && n.getAttribute('text-anchor') === 'middle');
  const edge = labels.filter((n) => /history__edge/.test(n.getAttribute('class'))).map((n) => n.textContent);
  assert.deepEqual(edge, ['Dec 25'], '40 px of label beside "now" on a phone');
  const css = await (await import('node:fs/promises')).readFile(new URL('../static/assets/css/app.css', import.meta.url), 'utf8');
  assert.match(css, /@media \(max-width: 40rem\) \{ \.history__edge \{ display: none; \} \}/);
  assert.match(css, /\.dgroup__visit > \.sev \{ flex: none; flex-wrap: nowrap; \}/, 'a severity is never squeezed out of its row');
});

test('export: "can no longer be opened" speaks of the matching visits, or of the addresses, never of the wrong one', async () => {
  const { addressPlan, readPlan } = await import('../static/assets/js/lib/exportplan.js');
  // As the server counts one group of 7 days: the same addresses, two counts.
  const say = (include, only) => addressPlan(readPlan({ include, events: {}, addresses: { included: 391, only_remembered: only } }));
  assert.match(say('visits', 270), /The matching visits of 270 of them can no longer be opened here/);
  assert.match(say('visitors', 150), /^391 addresses\. 150 of them can no longer be opened here/);
  assert.match(say('', 545), /They can no longer be opened|of them can no longer be opened/);
  assert.match(say('visits', 391), /The matching visits of all of them can/);
});
