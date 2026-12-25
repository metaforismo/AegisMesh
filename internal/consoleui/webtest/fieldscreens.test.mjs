// The Field, Sessions and a session's story, rendered into the fake DOM with
// a scripted API: what each says when data is there, sampled, missing (an
// older server), empty or failing, and that received text only ever becomes
// Text nodes inside the evidence label.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fakedom.mjs';

const doc = createFakeDocument();
const proto = Object.getPrototypeOf(doc.body);
const classes = (el) => (el.getAttribute('class') || '').split(' ').filter(Boolean);
Object.defineProperty(proto, 'classList', { get() {
  const el = this;
  const set = (list) => el.setAttribute('class', list.join(' '));
  return {
    add: (...c) => set([...new Set([...classes(el), ...c])]), remove: (...c) => set(classes(el).filter((x) => !c.includes(x))),
    contains: (c) => classes(el).includes(c), toggle: (c, on = !classes(el).includes(c)) => { if (on) set([...new Set([...classes(el), c])]); else set(classes(el).filter((x) => x !== c)); return on; },
  };
} });
Object.defineProperty(proto, 'dataset', { get() { return (this.data ||= {}); } });
Object.defineProperty(proto, 'children', { get() { return this.childNodes.filter((c) => c.nodeType === 1); } });
Object.defineProperty(proto, 'lastChild', { get() { return this.childNodes.at(-1) ?? null; } });
Object.defineProperty(proto, 'nextSibling', { get() { const p = this.parentNode?.childNodes || []; return p[p.indexOf(this) + 1] ?? null; } });
proto.insertBefore = function insertBefore(n, ref) { this.appendChild(n); if (ref) { this.childNodes.pop(); this.childNodes.splice(this.childNodes.indexOf(ref), 0, n); } return n; };
proto.querySelector = () => null;
proto.scrollIntoView = () => {};
doc.addEventListener = () => {};
doc.removeEventListener = () => {};
doc.querySelector = () => null;
globalThis.document = doc;
globalThis.innerWidth = 1440;
globalThis.innerHeight = 900;
globalThis.localStorage = { getItem: () => 'done', setItem() {} };
let wide = true;
globalThis.matchMedia = (q) => ({ matches: /min-width/.test(q) ? wide : !wide, addEventListener() {}, removeEventListener() {} });
globalThis.location = { replace(h) { this.hash = h; } };

const { default: field } = await import('../static/assets/js/screens/overview.js');
const { default: sessionsScreen } = await import('../static/assets/js/screens/sessions.js');
const { default: story } = await import('../static/assets/js/screens/session.js');
const { sessionTrackView, trackGlyph, campaignTrackView } = await import('../static/assets/js/ui/track.js');

const has = (c) => (n) => classes(n).includes(c);
const all = (root, pred) => root.querySelectorAll(pred);
const one = (root, pred) => { const r = all(root, pred); assert.ok(r.length >= 1, 'found'); return r[0]; };
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

const NOW = Date.parse('2026-12-21T12:00:00Z');
const iso = (ms) => new Date(ms).toISOString();
const EVIL = '<img src=x onerror=alert(1)>‮txt.exe';
const sid = (n) => n.toString(16).padStart(32, '0');
const visit = (n, o = {}) => ({
  id: sid(n), source: `192.0.2.${n}`, first_seen: iso(NOW - (n + 1) * 3600e3), last_seen: iso(NOW - n * 3600e3), duration_ms: 3600e3, event_count: 9, sensors: ['web', 'ssh-decoy'], sensor_kinds: ['http', 'ssh'],
  max_severity: 'low', classification_counts: { interaction: 9 }, rule_ids: [], cadence: { median_gap_ms: 1000 }, automation: { assessment: 'mixed', evidence: [] }, campaign_id: null, actor: { assessment: 'inconclusive', signals: [] }, ...o,
});
const buckets = Array.from({ length: 48 }, (_, i) => ({ start: iso(NOW - (48 - i) * 1800e3), interaction: i, canary_invocation: 0, correlation_signal: 0 }));
const OV = {
  window: '24h', generated_at: iso(NOW), totals: { events: 785, canary_invocation: 60 }, previous_totals: { events: 236 }, by_severity: { critical: 40 }, buckets,
  by_sensor: [{ sensor_id: 'web', kind: 'http', events: 700, buckets }, { sensor_id: 'ssh-decoy', kind: 'ssh', events: 85, buckets }], top_rules: [{ rule_id: 'PI-001', title: 'Prompt-injection phrasing', severity: 'high', events: 5 }],
  top_sources: [{ source: EVIL, events: 107 }], recent_signals: [{ id: sid(99), time: iso(NOW), sensor: { id: 'c', kind: '' }, classification: 'correlation_signal', source: 'x', summary: EVIL, severity: '', rule_ids: ['COR-005'] }], open_investigations: 2, index: { events: 1787 },
};
const group = (code, visitors, o = {}) => ({ code, label: code, rule_id: '', visitors, visits: visitors + 2, new_visitors: visitors, last_seen: iso(NOW), examples: [], ...o });
const grouped = (...groups) => async () => ({ window: '24h', as_of: iso(NOW), visitors: 359, visits: 448, groups, ungrouped: { visitors: 0, visits: 0 }, examples_withheld: false });
const missing = async () => { throw Object.assign(new Error('no route'), { status: 404, code: 'not_found' }); };
function ctx(api, { query = {}, params = {}, can = () => true } = {}) {
  const tools = [];
  return { api: { node: async () => null, ...api }, route: { name: 'x', path: 'x', query, params }, signal: new AbortController().signal, can, navigate() {}, tools: (...n) => tools.push(...n), toolNodes: tools, session: {}, setTitle() {} };
}
// Received text may only sit in Text nodes under an evidence label, or in
// attributes that are never markup.
function assertEvidence(root, needle) {
  const holders = all(root, (n) => n.childNodes.some((c) => c.nodeType === 3 && c.data.includes(needle)));
  assert.ok(holders.length >= 1, 'the text is shown');
  for (const el of holders) assert.ok(classes(el).includes('evidence'), `${el.tagName}.${classes(el).join('.')} shows received text outside an evidence label`);
}

test('field: the title is the answer, the drawing carries the visits, received text is evidence', async () => {
  const root = doc.createElement('div');
  const c = ctx({ overview: async () => OV, sessions: async () => ({ sessions: [visit(1, { source: EVIL, max_severity: 'critical', rule_ids: ['HT-001'] }), visit(2), visit(3)], total_matched: 3, next_cursor: '', bounds: {} }), visitGroups: grouped(group('planted_credential_returned', 1, { examples: [visit(1, { source: EVIL, max_severity: 'critical' })] })), digest: async () => ({ new_sources: 10 }), campaigns: async () => ({ items: [] }), posture: async () => ({ checks: [] }) });
  await field.render(root, c);
  assert.equal(all(root, (n) => n.tagName === 'h1').length, 1);
  assert.equal(one(root, (n) => n.tagName === 'h1').textContent, '785 events in the last 24 hours, about three times the day before');
  assert.equal(all(root, has('ttrack')).length, 3);
  const track = one(root, (n) => has('ttrack')(n) && n.getAttribute('href') === `#/sessions/${sid(1)}`);
  assert.match(track.getAttribute('aria-label'), /critical severity/);
  assert.equal(all(root, (n) => has('ttrack')(n) && n.getAttribute('tabindex') === '0').length, 1, 'one tab stop for the visits');
  assert.equal(all(root, (n) => has('vol__hit')(n) && n.getAttribute('tabindex') === '0').length, 1, 'one tab stop for the volume strip');
  assert.match(one(root, has('field__note')).textContent, /^All 3 visits drawn\./);
  assert.match(one(root, has('look-group')).textContent, /^1 visitor sent a planted credential back/);
  assert.match(root.textContent, /10sources not seen the day before/);
  assertEvidence(root, 'onerror');
  assert.ok(all(root, has('evidence__ctl')).some((n) => n.textContent === 'RLO'), 'direction controls are drawn, not applied');
  assert.equal(c.toolNodes.length, 1, 'the time window sits in the second row');
});

test('field: the same visits as a table, with the same words', async () => {
  const root = doc.createElement('div');
  await field.render(root, ctx({ overview: async () => OV, sessions: async () => ({ sessions: [visit(1, { source: EVIL }), visit(2)], total_matched: 2 }) }));
  const btn = one(root, (n) => n.tagName === 'button' && n.textContent === 'Table');
  btn.dispatch('click');
  assert.equal(btn.getAttribute('aria-pressed'), 'true');
  const table = one(root, has('field__table'));
  assert.equal(all(table, (n) => n.tagName === 'tr').length, 1 + 2 + 1 + 48, 'visits, then every time bucket');
  assertEvidence(table, 'onerror');
});

test('field: a sample says how many of how many, and from when visits are known', async () => {
  const root = doc.createElement('div');
  let calls = 0;
  await field.render(root, ctx({
    overview: async () => OV,
    sessions: async (q, cursor) => { calls++; return { sessions: Array.from({ length: 40 }, (_, i) => visit(cursor ? 200 + i : i + 1, { first_seen: iso(NOW - 3 * 3600e3), last_seen: iso(NOW - 60e3) })), total_matched: 1325, next_cursor: 'c', bounds: { scan_truncated: true } }; },
  }));
  await settle();
  const note = one(root, has('field__note')).textContent;
  assert.match(note, /^\d+ of 1,325 visits drawn, from the newest \d+\. Before Dec 21 09:00 UTC only counts are known, not visits\.$/);
  assert.equal(calls, 3, 'two more pages at most');
});

test('field: a cursor that stops working leaves what is drawn', async () => {
  const root = doc.createElement('div');
  await field.render(root, ctx({ overview: async () => OV, sessions: async (q, cursor) => { if (cursor) throw new Error('changed'); return { sessions: [visit(1)], total_matched: 300, next_cursor: 'c' }; } }));
  await settle();
  assert.match(one(root, has('field__note')).textContent, /^1 of 300 visits drawn/);
});

test('field: an older server without sessions, digest, campaigns or posture still answers', async () => {
  const root = doc.createElement('div');
  await field.render(root, ctx({ overview: async () => OV, sessions: missing, digest: missing, campaigns: missing, posture: missing }));
  assert.match(one(root, (n) => n.tagName === 'h1').textContent, /785 events/);
  assert.equal(all(root, has('ttrack')).length, 0);
  assert.equal(all(root, has('vol__hit')).length, 48, 'the counts are still drawn');
  assert.match(one(root, has('field__note')).textContent, /No visits to draw/);
  assertEvidence(one(root, has('looks')), 'onerror');
  assert.match(root.textContent, /open cases/);
});

test('field: visits that are slow to arrive are drawn in place', async () => {
  const root = doc.createElement('div');
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  await field.render(root, ctx({ overview: async () => OV, sessions: () => gate, visitGroups: async () => { await gate; return grouped(group('canary_touched', 2))(); } }));
  assert.match(one(root, has('field__note')).textContent, /Reading visits/);
  assert.equal(all(root, has('looks--wait')).length, 1);
  release({ sessions: [visit(1), visit(2)], total_matched: 2 });
  await settle();
  assert.equal(all(root, has('ttrack')).length, 2);
  assert.equal(all(root, has('looks--wait')).length, 0);
});

test('field: nothing recorded yet, and a quiet window, say different things', async () => {
  const empty = { ...OV, totals: { events: 0 }, previous_totals: { events: 0 } };
  const first = doc.createElement('div');
  await field.render(first, ctx({ overview: async () => ({ ...empty, index: { events: 0 } }) }));
  assert.match(first.textContent, /No events recorded yet/);
  assert.match(first.textContent, /aegismesh demo --console/);
  const quiet = doc.createElement('div');
  await field.render(quiet, ctx({ overview: async () => empty }));
  assert.match(quiet.textContent, /No events in the last 24 hours/);
  assert.equal(one(quiet, (n) => n.textContent === 'Show 7 days' && n.tagName === 'a').getAttribute('href'), '#/overview?window=7d');
});

test('field: an overview that fails is the shell’s to explain', async () => {
  await assert.rejects(field.render(doc.createElement('div'), ctx({ overview: async () => { throw new Error('down'); } })));
});

test('visits: the server’s total in the title; nothing is counted over the rows that happen to be listed', async () => {
  wide = true;
  const root = doc.createElement('div');
  const s = [visit(1, { source: EVIL, actor: { assessment: 'likely_automated', signals: [] } }), visit(2)];
  await sessionsScreen.render(root, ctx({ sessions: async () => ({ sessions: s, total_matched: 139, next_cursor: 'c', bounds: {} }) }));
  assert.equal(one(root, (n) => n.tagName === 'h1').textContent, '139 visits in the last 24 hours');
  assert.doesNotMatch(one(root, has('page-head__lead')).textContent, /\d/, 'no number of its own');
  assertEvidence(root, 'onerror');
  const links = all(root, has('vrow__link')).map((a) => a.getAttribute('href'));
  assert.deepEqual(links, [`#/x?open=${sid(1)}`, `#/x?open=${sid(2)}`], 'wide: beside the list, kept in the address');
  assert.equal(all(root, has('tglyph')).length, 2);
  wide = false;
  const phone = doc.createElement('div');
  await sessionsScreen.render(phone, ctx({ sessions: async () => ({ sessions: s, total_matched: 2 }) }));
  assert.deepEqual(all(phone, has('vrow__link')).map((a) => a.getAttribute('href')), [`#/sessions/${sid(1)}`, `#/sessions/${sid(2)}`]);
  wide = true;
});

const step = (i, o = {}) => ({ event_id: sid(1000 + i), node_id: 'local', time: iso(NOW + i * 700), gap_ms: i ? 700 : null, sensor: i % 2 ? 'web' : 'ssh-decoy', kind: i % 2 ? 'http' : 'ssh', classification: 'interaction', rule_ids: [], summary: `step ${i}`, ...o });
const DETAIL = { ...visit(7), source: EVIL, sensors: ['correlate', 'ssh-decoy', 'web'], sensor_kinds: ['correlation', 'http', 'ssh'], duration_ms: 2800, timeline: [step(0), step(1, { summary: EVIL, rule_ids: ['PI-001'] }), step(2), step(3, { sensor: 'correlate', kind: 'correlation', classification: 'correlation_signal', rule_ids: ['COR-005'] })], phases: [{ stage: 'discovery', first_seen: iso(NOW), last_seen: iso(NOW + 2100), event_ids: [0, 1, 2, 3].map((i) => sid(1000 + i)) }], bounds: {} };

test('sessions: the pane opens the chosen visit, and says so when it is gone', async () => {
  const root = doc.createElement('div');
  const asked = [];
  const api = { sessions: async () => ({ sessions: [visit(1), visit(7)], total_matched: 2 }), attackSession: async (id) => { asked.push(id); if (id === sid(1)) return missing(); return DETAIL; } };
  const res = await sessionsScreen.render(root, ctx(api));
  res.mounted();
  await settle();
  assert.match(one(root, has('pane')).textContent, /can no longer be read here/, 'the first row opens by itself');
  res.update({ name: 'x', path: 'x', query: { open: sid(7) }, params: {} });
  await settle();
  assert.deepEqual(asked, [sid(1), sid(7)]);
  const pane = one(root, has('pane'));
  assert.equal(all(pane, has('visit__step')).length, 4);
  assertEvidence(pane, 'onerror');
  assert.equal(all(root, (n) => n.getAttribute('aria-current') === 'true').length, 1);
  // A tampered id in the address is ignored.
  res.update({ name: 'x', path: 'x', query: { open: '../../etc' }, params: {} });
  await settle();
  assert.equal(asked.at(-1), sid(1));
  res.cleanup();
});

test('story: title, drawing and list say the same steps; the reading is hedged once', async () => {
  const root = doc.createElement('div');
  await story.render(root, ctx({ attackSession: async () => DETAIL }, { params: { id: DETAIL.id } }));
  const h1 = one(root, (n) => n.tagName === 'h1');
  assert.match(h1.textContent, / touched 2 decoys in 2\.8\u00a0s$/, 'a number stays with its unit');
  assert.ok(all(h1, has('evidence')).length === 1);
  assertEvidence(root, 'onerror');
  assert.equal(all(root, has('visit__step')).length, 4);
  assert.equal(all(root, has('step')).length, 4);
  // The drawing links to the same places as the list.
  assert.deepEqual(all(root, has('visit__step')).map((n) => n.getAttribute('href')), all(root, has('story__summary')).map((n) => n.getAttribute('href')));
  assert.equal(all(root, (n) => has('visit__step')(n) && n.getAttribute('tabindex') === '0').length, 1);
  assert.equal(all(root, (n) => n.childNodes.some((c) => c.nodeType === 3 && /not a verdict/.test(c.data))).filter((n) => !/tkey/.test(classes(n).join())).length, 1);
  assert.doesNotMatch(root.textContent, /\bis (a bot|automated|an attacker)\b/i);
});

test('rule-written text is plain, whatever a visitor wrote is evidence, in the story, the pane and the field', async () => {
  // The source key may hold anything; a rule can quote it.
  const quoted = `COR-002 · ${EVIL} probed /etc/passwd twice`;
  const timeline = [
    step(0, { summary: 'COR-006 · one source touched multiple AI API families', rule_ids: ['PI-001'] }), // a visitor who writes like a rule
    step(1, { sensor: 'correlate', kind: 'correlation', classification: 'correlation_signal', summary: 'COR-006 · one source touched multiple AI API families' }),
    step(2, { sensor: 'correlate', kind: 'correlation', classification: 'correlation_signal', summary: quoted }),
  ];
  const detail = { ...DETAIL, timeline, phases: [] };
  const check = (root, where) => {
    const rows = all(root, has('step')).filter((n) => /COR-00/.test(n.textContent));
    assert.equal(rows.length, 3, where);
    assert.equal(all(rows[0], has('evidence'))[0].textContent, timeline[0].summary, `${where}: only the classification makes it a rule's`);
    assert.equal(all(rows[0], has('rule-text')).length, 0);
    assert.equal(all(rows[1], has('evidence')).length, 0, `${where}: no label on the console's own words`);
    assert.equal(one(rows[1], has('rule-text')).textContent, timeline[1].summary);
    assert.deepEqual(all(rows[2], has('evidence')).map((n) => n.textContent), [EVIL.replace('\u202e', 'RLO'), '/etc/passwd'], `${where}: what came from outside keeps its label`);
    assertEvidence(rows[2], 'onerror');
  };
  const page = doc.createElement('div');
  await story.render(page, ctx({ attackSession: async () => detail }, { params: { id: detail.id } }));
  check(page, 'story');
  const list = doc.createElement('div');
  const res = await sessionsScreen.render(list, ctx({ sessions: async () => ({ sessions: [visit(7)], total_matched: 1 }), attackSession: async () => detail }));
  res.mounted();
  await settle();
  check(one(list, has('pane')), 'pane');
  res.cleanup();
  const overview = doc.createElement('div');
  await field.render(overview, ctx({ overview: async () => ({ ...OV, recent_signals: [{ ...OV.recent_signals[0], summary: timeline[1].summary }] }), sessions: missing }));
  assert.equal(one(one(overview, has('looks')), has('rule-text')).textContent, timeline[1].summary);
});

test('story: a cut timeline says how much is drawn; an older server keeps its automation reading', async () => {
  const root = doc.createElement('div');
  await story.render(root, ctx({ attackSession: async () => ({ ...DETAIL, actor: undefined, automation: { assessment: 'consistent_with_automation', evidence: [{ code: 'sub_second_cadence', detail: 'median 700 ms' }] }, event_count: 900, timeline_truncated: true }) }, { params: { id: DETAIL.id } }));
  assert.match(root.textContent, /First 4 of 900 events drawn\./);
  assert.match(root.textContent, /Consistent with automation\./);
  assert.match(root.textContent, /Sub-second pacemedian 700 ms/);
  const viewer = doc.createElement('div');
  await story.render(viewer, ctx({ attackSession: async () => DETAIL }, { params: { id: DETAIL.id }, can: () => false }));
  assert.equal(all(viewer, (n) => n.tagName === 'button' && /investigation/.test(n.textContent)).length, 0, 'no action the role does not have');
});

test('drawing: a visit with no steps, a glyph with no surfaces and a campaign without marks draw nothing false', () => {
  assert.equal(all(sessionTrackView({ timeline: [] }).el, has('visit__step')).length, 0);
  const g = trackGlyph({ sensor_kinds: ['nope'] });
  assert.equal(all(g, has('tmark')).length, 0);
  assert.equal(g.getAttribute('aria-hidden'), 'true');
  assert.equal(campaignTrackView({ steps: [{}], sessions: [visit(1), visit(2)] }, { sessionHref: () => '#/x' }), null);
  const el = campaignTrackView({ steps: [{}, {}], sessions: [1, 2, 3].map((n) => visit(n, { source: EVIL, step_marks: [{ index: 0, offset_ms: 0 }, { index: 1, offset_ms: n * 1000 }] })) }, { sessionHref: (id) => `#/sessions/${id}` });
  assert.equal(all(el, has('route__strand')).length, 4);
  assertEvidence(el, 'onerror');
});
