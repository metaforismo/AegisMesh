// Numbers that must agree, and sentences that must be true. An operator saw
// "76 visitors" on the home page turn into 33 after a visit to the digest,
// "13,320 events in the last 7 days" that covered two of them, and "nothing
// newer" said about 69 sources of which five were asked. Each test here
// fails on the code that did that.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, one, has, h1, hrefs, settle, assertEvidence, visit, event, iso, missing, sid, NOW, EVIL } from './screendom.mjs';

const { default: field } = await import('../static/assets/js/screens/overview.js');
const { default: digest } = await import('../static/assets/js/screens/digest.js');
const { default: bait } = await import('../static/assets/js/screens/honeytokens.js');
const { default: visits } = await import('../static/assets/js/screens/sessions.js');
const { default: sources } = await import('../static/assets/js/screens/sources.js');
const { default: node, readableFrom } = await import('../static/assets/js/screens/node.js');
const { default: story } = await import('../static/assets/js/screens/session.js');
const { default: campaign } = await import('../static/assets/js/screens/campaign.js');
const { default: casePage, LAST_COPY } = await import('../static/assets/js/screens/investigation.js');
const { default: caseList } = await import('../static/assets/js/screens/investigations.js');
const { freshEvidence, freshList } = await import('../static/assets/js/ui/casebrief.js');
const { downloadActions, savedText } = await import('../static/assets/js/ui/downloads.js');
const { downloadFacts } = await import('../static/assets/js/lib/download.js');
const { addressScope, SCOPES } = await import('../static/assets/js/lib/address.js');
const { readCoverage, coverageNote, coveredWhen, mayCompare } = await import('../static/assets/js/lib/coverage.js');
const { digestSummary, caseSummary, lastConclusion, REAL_SYSTEMS } = await import('../static/assets/js/lib/summary.js');
const { digestTitle } = await import('../static/assets/js/screens/digest.js');
const { actorProfile, SIGNALS } = await import('../static/assets/js/lib/insight.js');
const { normalizeNotification, groupByDay } = await import('../static/assets/js/lib/notify.js');
const { fieldAnswer } = await import('../static/assets/js/lib/visit.js');
const { ApiError } = await import('../static/assets/js/lib/api.js');
const W = await import('../static/assets/js/lib/workspace.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return { root, res: res || {} }; };
const button = (root, text) => all(root, (n) => n.tagName === 'button' && n.textContent === text)[0];
const full = { since: iso(NOW - 86400e3), until: iso(NOW), oldest_readable: iso(NOW - 2 * 86400e3), status: 'full', limited_by: 'index_byte_budget' };
const partial = { ...full, since: iso(NOW - 7 * 86400e3), oldest_readable: '2026-12-23T11:38:58Z', status: 'partial' };
const g = (code, visitors, o = {}) => ({ code, label: code, rule_id: '', visitors, visits: visitors + 2, new_visitors: visitors, last_seen: iso(NOW), examples: [visit(1)], ...o });
const GROUPS = { window: '24h', as_of: iso(NOW), visitors: 359, visits: 448, examples_withheld: false, window_coverage: full, groups: [g('planted_credential_reused', 76), g('planted_credential_returned', 76, { new_visitors: 0 }), g('planted_instruction_followed', 41), g('rule:PI-001', 9, { label: `phrase ${EVIL}`, examples: [] })] };
const OV = {
  window: '24h', generated_at: iso(NOW), visitor_events: 6978, tool_signals: 1052, previous_visitor_events: 4500, totals: { events: 8030, sources: 359, canary_invocation: 436, correlation_signal: 1052 }, previous_totals: { events: 5219 },
  window_coverage: full, previous_window_coverage: partial, by_severity: { critical: 128 }, buckets: [], by_sensor: [{ sensor_id: 'web', kind: 'http', events: 6978, buckets: [] }], top_rules: [], top_sources: [], recent_signals: [], index: { events: 13320, history: 'truncated', oldest: partial.oldest_readable },
};
const DIGEST = { window: '24h', as_of: iso(NOW), visitor_events: 6978, totals: { events: 8030, interaction: 6542, canary_invocation: 436, correlation_signal: 1052, sources: 359, sensors_active: 5 }, previous_totals: { events: 91 }, previous_visitor_events: 77, window_coverage: full, previous_window_coverage: partial, visit_groups: GROUPS, honeytoken_hits: 128, agent_canary_hits: 41, top_rules: [], new_techniques: [], open_investigations: 0, dry_run_recommendations: 0, limits: {}, bounds: {} };
// A page of visits that knows of three: the answer must not come from it.
const sample = async (q, cursor) => ({ sessions: [visit(cursor ? 5 : 1, { rule_ids: ['COR-008', 'HT-001'], max_severity: 'critical' })], total_matched: 448, next_cursor: cursor ? '' : 'c', window_coverage: full });

test('the Field, the digest and Planted bait give the same numbers, before and after more visits arrive', async () => {
  const api = { overview: async () => OV, sessions: sample, visitGroups: async () => GROUPS, digest: async () => DIGEST, honeytokens: async () => ({ honeytokens: [{ id: 'decoy-key', kind: 'credential', sensor_ids: ['web'], hit_count: 128, last_hit: iso(NOW), sources: Array.from({ length: 76 }, (_, i) => `192.0.2.${i}`) }], bounds: {} }) };
  const heads = (root) => all(root, has('look-group')).map((n) => n.childNodes[0].textContent.replace('See all', ''));
  const f = doc.createElement('div');
  await field.render(f, ctx(api));
  const first = heads(f);
  assert.deepEqual(first.slice(0, 2), ['76 visitors used a planted credential on another decoy', '41 visitors followed a planted instruction'], 'a group that adds nobody is left out');
  await settle();
  assert.deepEqual(heads(f), first, 'reading more visits for the drawing changes no number');
  assertEvidenceFree(f);
  const d = await show(digest, ctx(api));
  assert.deepEqual(all(d.root, has('dgroup__text')).map((n) => n.textContent).slice(0, 2), first.slice(0, 2));
  const b = await show(bait, ctx(api));
  assert.match(one(b.root, has('page-head__lead')).textContent, /^76 visitors sent a planted credential back and 41 followed a planted instruction\./);
  // Each of them opens the whole group.
  for (const root of [f, d.root]) assert.ok(hrefs(root).includes('#/sessions?window=24h&group=planted_credential_reused'));
  assert.ok(hrefs(b.root).includes('#/sessions?window=24h&group=planted_credential_returned'));
  // And the title is what the lanes add up to, without AegisMesh's own signals.
  assert.equal(h1(f), '6,978 events in the last 24 hours');
  assert.equal(h1(d.root), '6,978 events in the last 24 hours');
});
// A rule's title may be anything a rule file holds; it stays a Text node.
function assertEvidenceFree(root) { assert.equal(all(root, (n) => n.tagName === 'img').length, 0); }

test('a server without the grouping: nothing is counted from the visits in hand', async () => {
  const { root } = await show(field, ctx({ overview: async () => OV, sessions: sample, visitGroups: missing }));
  assert.equal(all(root, has('look-group')).length, 0);
  assert.doesNotMatch(root.textContent, /\d+ visitors? (used|sent|followed)/);
});

test('a role that may not read evidence gets the digest’s counts, and no link that would refuse it', async () => {
  const withheld = { ...DIGEST, visit_groups: { ...GROUPS, examples_withheld: true, groups: GROUPS.groups.map((x) => ({ ...x, examples: [], last_seen: '' })) } };
  const { root } = await show(digest, ctx({ digest: async () => withheld }, { can: (p) => p === 'analysis.read' }));
  assert.match(root.textContent, /76 visitors used a planted credential/);
  assert.ok(!hrefs(root).some((h) => /^#\/(sessions|events|honeytokens|sources)/.test(h || '')));
});

test('a window that is only partly readable is named by where it starts', () => {
  const c = readCoverage(partial);
  assert.equal(fieldAnswer({ ...OV, window_coverage: partial, visitor_events: 11555 }, '7d').title, '11,555 events since Dec 23 11:38 UTC');
  assert.equal(digestTitle({ ...DIGEST, window: '7d', window_coverage: partial, visitor_events: 7118 }, '7d'), '7,118 events since Dec 23 11:38 UTC');
  assert.equal(coveredWhen(readCoverage(full), 'in the last 24 hours'), 'in the last 24 hours');
  assert.match(coverageNote(c), /64 MiB.*still on disk/);
  assert.equal(coverageNote(readCoverage(full)), '', 'a limit that did not cut this window is not mentioned');
  assert.equal(readCoverage({ status: 'maybe' }), null);
  assert.equal(mayCompare(partial, true), false, 'the server’s word wins over the guess');
  assert.equal(mayCompare(undefined, true), true);
});

test('node: nothing lost on the way in, and how far back one can read, are two sentences', async () => {
  const n = { healthy: true, sensors: { wanted: 4, started: 4 }, bus: { dropped_events: 0, dropped_by_class: { low: 0, high_value: 0, low_shed: 0 } }, storage: { healthy: true }, index: { events: 13320, capacity: 50000, oldest: partial.oldest_readable, history: 'truncated' } };
  const { root } = await show(node, ctx({ node: async () => n, overview: async () => ({ window_coverage: partial }) }));
  assert.equal(h1(root), 'Healthy, and nothing was lost on the way in');
  assert.match(one(root, has('page-head__lead')).textContent, /What you can read here starts Dec 23 11:38 UTC\. Older evidence is still on disk\./);
  assert.match(root.textContent, /reached its limit of 64 MiB at 13,320 events, before the 50,000 it may hold/);
  assert.doesNotMatch(root.textContent, /13,320 of 50,000|every event was kept/);
  assert.match(readableFrom({ index: { ...n.index, events: 50000 } }).why, /holds at most 50,000 events, and is full/);
  assert.match(readableFrom(n).why, /holds the newest events only/, 'an unknown limit is not named');
  assert.equal(readableFrom({ index: { ...n.index, history: 'complete' } }).why, '');
});

test('visits: the server filters; an older one is said to be unable to', async () => {
  const asked = [];
  const c = ctx({ sessions: async (q) => { asked.push(q); return { sessions: [visit(1)], total_matched: 78, window_coverage: full }; }, visitGroups: async () => GROUPS }, { query: { group: 'planted_credential_reused', severity: 'critical', reading: 'nonsense' } });
  const { root, res } = await show(visits, c);
  assert.deepEqual(asked[0], { window: '24h', severity: 'critical', group: 'planted_credential_reused' });
  assert.equal(h1(root), '78 visits in the last 24 hours');
  assert.match(one(root, has('page-head__lead')).textContent, /^76 visitors used a planted credential on another decoy, critical severity\./);
  res.cleanup();
  const old = [];
  const o = ctx({ sessions: async (q) => { old.push(q); if (q.group) throw new ApiError(400, 'invalid_argument', 'unknown query parameter'); return { sessions: [visit(1)], total_matched: 448 }; }, visitGroups: missing }, { query: { group: 'canary_touched' } });
  const was = await show(visits, o);
  assert.equal(h1(was.root), '448 visits in the last 24 hours');
  assert.match(was.root.textContent, /This server cannot filter visits/);
  assert.equal(all(was.root, (n) => n.tagName === 'select').length, 0);
  was.res.cleanup();
});

test('sources: an older server is asked again without the order, and the page says what is missing', async () => {
  const rows = [{ source: '127.0.0.1', events: 17, max_severity: 'critical', kinds: ['http'], first_seen: iso(NOW - 60e3), last_seen: iso(NOW) }];
  const { root } = await show(sources, ctx({ sources: async (q) => { if (q.sort) throw new ApiError(400, 'invalid_argument', ''); return { sources: rows }; }, overview: async () => ({ totals: { sources: 359 } }), sessions: missing }));
  assert.equal(h1(root), '359 sources in the last 24 hours');
  assert.match(root.textContent, /The 1 with the most events, of 359\. This server cannot list the others/);
  assert.match(one(root, has('srcname')).textContent, /127\.0\.0\.1This machine/, 'one’s own machine does not read as a stranger');
});

test('addresses: this machine and private networks are told apart from the internet', () => {
  const at = { '127.0.0.1': 'loopback', '127.9.9.9': 'loopback', '::1': 'loopback', '[::1]': 'loopback', '::ffff:127.0.0.1': 'loopback', '10.1.2.3': 'private', '172.16.0.1': 'private', '172.32.0.1': '', '192.168.1.1': 'private', 'fd00::1': 'private', 'fe80::1': 'link', '169.254.1.1': 'link', '100.64.0.9': 'shared', '100.128.0.1': '', '203.0.113.7': '', '2001:db8::1': '', '127.0.0.999': '', 'fd-host': '', '10.0.0.1 or so': '', '': '', '<b>127.0.0.1</b>': '' };
  for (const [k, want] of Object.entries(at)) assert.equal(addressScope(k), want, k);
});

// ---- One visit ----------------------------------------------------------------

const step = (i, o = {}) => ({ event_id: sid(1000 + i), node_id: 'local', time: iso(NOW - 60e3 + i * 2000), gap_ms: i ? 2000 : null, sensor: 'web', kind: 'http', classification: 'interaction', rule_ids: [], summary: `step ${i}`, ...o });
const DETAIL = {
  ...visit(7), event_count: 4, cadence: { interactions: 3, median_gap_ms: 2000, min_gap_ms: 2000, regularity: 1 }, phases: [],
  timeline: [step(0), step(1, { rule_ids: ['LLM-001', 'HT-001'] }), step(1, { event_id: sid(2000), time: iso(NOW - 58e3 + 1), gap_ms: null, classification: 'correlation_signal', rule_ids: ['COR-008'], summary: 'COR-008 · x' }), step(2)],
  actor: { assessment: 'possibly_ai_agent', summary: 'consistent (agent_canary_followed)', basis: ['agent_canary_followed', 'later_code'], signals: Object.keys(SIGNALS).map((code, i) => ({ code, label: `Signal number ${i}`, strength: 'strong', present: code === 'agent_canary_followed', detail: '' })) },
  other_visits: { count: 1, max_severity: 'high', visits: [visit(9, { max_severity: 'high', first_seen: iso(NOW - 7 * 3600e3), last_seen: iso(NOW - 6 * 3600e3) })] }, cases: [{ id: 'inv_abc', title: 'Looking at it', status: 'open', events: 4 }],
};
test('visit: what the reading rests on, its pace without AegisMesh’s own signals, why a step matters', async () => {
  const { root } = await show(story, ctx({ attackSession: async () => DETAIL }, { params: { id: DETAIL.id } }));
  assert.match(one(root, has('reading')).textContent, /^Reads as a possible AI agent, because it followed an instruction planted for AI agents\. 1 of 13 signals observed/);
  assert.doesNotMatch(root.textContent, /agent_canary_followed|later_code/, 'no raw codes');
  // Two gaps of two seconds; the signal 1 ms after a step is not one.
  assert.deepEqual(all(root, has('cadence__count')).map((n) => Number(n.textContent)).reduce((a, b) => a + b), 2);
  assert.match(root.textContent, /Measured between 3 things it did/);
  const why = one(root, has('step__why'));
  assert.equal(why.textContent, 'Sent a planted credential back');
  // The reading comes before the steps: on a phone, that is the order.
  const html = root.textContent;
  assert.ok(html.indexOf('Reads as a possible AI agent') < html.indexOf('Step by step'));
});

test('visit: its other visits and the case that already holds it; opening another is second', async () => {
  const { root } = await show(story, ctx({ attackSession: async () => DETAIL }, { params: { id: DETAIL.id } }));
  assert.match(root.textContent, /It made one other visit/);
  assert.ok(hrefs(root).includes(`#/sessions/${sid(9)}`));
  assert.match(one(root, has('incase')).textContent, /Already in Looking at it \(open\), with all of its events attached/);
  const go = all(root, (n) => n.tagName === 'a' && n.textContent === 'Go to the case')[0];
  assert.equal(go.getAttribute('href'), '#/investigations/inv_abc');
  assert.ok(has('btn--primary')(go));
  assert.ok(button(root, 'Open another case'));
  // Withheld is not "none": a role without the permission is told nothing.
  const none = await show(story, ctx({ attackSession: async () => ({ ...DETAIL, cases: null, other_visits: undefined }) }, { params: { id: DETAIL.id }, can: () => false }));
  assert.equal(all(none.root, has('incase')).length, 0);
  assert.equal(all(none.root, has('others')).length, 0);
});

test('campaign: the title counts the steps the list marks "Every visit"', async () => {
  const raw = { id: 'cmp_a8dae168afe0', label: 'x', fingerprint_steps: 8, source_count: 69, sources: ['192.0.2.1'], session_count: 70, sessions: [], steps: Array.from({ length: 11 }, (_, i) => ({ index: i, sensor_kind: 'http', shape: `s${i}`, stage: 'discovery', sessions: i < 9 ? 70 : 31 })) };
  const { root } = await show(campaign, ctx({ campaign: async () => raw }, { params: { id: raw.id } }));
  assert.equal(h1(root), '69 sources took the same 9 steps');
  assert.equal(all(root, (n) => has('step__when')(n) && n.textContent === 'Every visit').length, 9);
  assert.match(root.textContent, /9 that every visit took and 2 that only some did\./);
});

test('readings: thirteen signals, each with words; the server’s label is what is shown', () => {
  const p = actorProfile(DETAIL.actor);
  assert.equal(p.checked, 13);
  assert.equal(p.tally, '1 of 13 signals observed');
  for (const s of Object.values(SIGNALS)) assert.ok(s.because && s.looked, s.title);
  assert.equal(actorProfile({ assessment: 'inconclusive', basis: [], signals: [] }).basis, '');
});

// ---- Cases ---------------------------------------------------------------------

const KEPT = (id, o = {}) => ({ event_id: id, state: 'kept', indexed: true, reason: '', payload_sha256: 'ab', bytes: 9, kept_at: iso(NOW), searched_at: null, ...o });
const CASE = { id: 'inv_1', title: 'Case 1', status: 'open', priority: 'high', assignee: null, archived_at: null, archived_by: null, event_ids: [sid(1), sid(2), sid(3)], events: [event(1), event(2)], notes: [], activity: [], origin: null, created_by: 'ana', created_at: iso(NOW - 9e6), updated_at: iso(NOW),
  summary: { sources: 2, sensors: ['web'], max_severity: 'critical', rule_ids: ['HT-001'], first_seen: event(2).time, last_seen: event(1).time },
  evidence: [KEPT(sid(1)), KEPT(sid(2), { state: 'indexed', reason: 'case_limit', kept_at: null }), KEPT(sid(3), { state: 'gone', indexed: false, reason: 'not_indexed', kept_at: null })] };

test('what is new: every source is answered for, or the sentence says how many were', async () => {
  const from = Array.from({ length: 69 }, (_, i) => event(10, { id: sid(100 + i), source: `198.51.100.${i}` }));
  const inv = { events: from };
  const calls = [];
  const all69 = { sources: async (q, cursor) => { calls.push(q); return { sort: q.sort, sources: from.map((e, i) => ({ source: e.source, last_seen: iso(NOW - (i === 40 ? 60e3 : 20 * 60e3)) })).sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen)), next_cursor: '' }; }, events: async (f) => { calls.push(f); return { total_matched: 13 }; } };
  const some = await freshEvidence(ctx(all69), inv);
  assert.deepEqual([some.checked, some.of, some.rows.map((r) => [r.source, r.n])], [69, 69, [['198.51.100.40', 13]]], 'the 41st source came back, and five questions would have missed it');
  assert.equal(calls.length, 2, 'one list and one count, not 69 questions');
  const text = (f) => { const el = doc.createElement('div'); for (const n of [freshList(f)].flat(2)) if (n) el.appendChild(n); return el.textContent; };
  assert.match(text(some), /^1 of its 69 sources came back/);
  assert.match(text({ rows: [], checked: 69, of: 69 }), /None of its 69 sources has sent anything newer/);
  // An older server: five are asked, and nothing is said about the others.
  const old = await freshEvidence(ctx({ sources: async () => { throw new ApiError(400, 'invalid_argument', ''); }, events: async () => ({ total_matched: 0 }) }), inv);
  assert.deepEqual([old.checked, old.of], [5, 69]);
  assert.match(text(old), /The 5 sources checked, of 69, sent nothing newer.*The other 64 were not checked, so they may have come back\./);
  assert.doesNotMatch(text(old), /Its sources have sent nothing newer/);
});

test('case: kept, only in memory and gone are said in words, with why, and a copy can be tried again', async () => {
  const tried = [];
  const c = ctx({ investigation: async () => CASE, events: async () => ({ total_matched: 0 }), assignees: async () => ({ assignees: [] }), attachEvent: async (id, e) => { tried.push(e); return CASE; } }, { params: { id: 'inv_1' } });
  const { root } = await show(casePage, c);
  assert.match(root.textContent, /1 kept with this case, 1 only in memory and 1 gone\./);
  assert.match(root.textContent, /this case already keeps as much as one case may/);
  assert.match(root.textContent, /It may still be in the stored evidence/, 'gone is not said to be deleted');
  assert.equal(all(root, has('chip--ev-indexed')).length, 1);
  button(root, 'Try to keep copies again').dispatch('click');
  await settle();
  assert.deepEqual(tried, [sid(2)], 'only the one a copy may still be made of');
});

test('case: detaching a kept event asks first, and the last copy is explained', async () => {
  const asked = [];
  const dialogs = [];
  const was = doc.body.appendChild;
  doc.body.appendChild = function appendChild(n) { if (n.tagName === 'dialog') { n.showModal = () => {}; n.close = () => n.dispatch('close'); dialogs.push(n); } return was.call(this, n); };
  try {
    const c = ctx({ investigation: async () => CASE, events: async () => ({ total_matched: 0 }), assignees: async () => ({ assignees: [] }), detachEvent: async (id, e) => { asked.push(e); throw Object.assign(new ApiError(403, 'forbidden', 'no other lasting copy'), { reason: 'last_copy' }); } }, { params: { id: 'inv_1' } });
    const { root } = await show(casePage, c);
    const before = all(root, has('lrow')).length;
    all(root, (n) => n.tagName === 'button' && n.getAttribute('aria-label') === `Detach event ${sid(1)}`)[0].dispatch('click');
    await settle();
    assert.deepEqual(asked, [], 'nothing is removed before the answer');
    assert.match(dialogs[0].textContent, /Any copy of it kept with this case is removed too/);
    all(dialogs[0], (n) => n.tagName === 'form')[0].dispatch('submit', { preventDefault() {} });
    await settle();
    assert.deepEqual(asked, [sid(1)]);
    assert.ok(dialogs[0].textContent.includes(LAST_COPY));
    assert.equal(all(root, has('lrow')).length, before, 'refused: it is still there');
  } finally { doc.body.appendChild = was; }
});

test('case: an archived one is read-only; deleting names what is lost and needs its own permission', async () => {
  const kept = { ...CASE, archived_at: iso(NOW - 60e3), archived_by: 'ada', notes: [{ time: iso(NOW - 9e5), author: 'ada', text: 'Done.' }] };
  const api = { investigation: async () => kept, events: async () => ({ total_matched: 0 }) };
  const writer = await show(casePage, ctx(api, { params: { id: 'inv_1' }, can: (p) => p !== 'investigations.delete' }));
  assert.equal(all(writer.root, (n) => n.tagName === 'textarea').length, 0);
  assert.equal(all(writer.root, (n) => n.tagName === 'button' && n.textContent === 'Detach').length, 0);
  assert.ok(button(writer.root, 'Restore'));
  assert.equal(button(writer.root, 'Delete for good'), undefined);
  assert.ok(button(writer.root, 'Short summary'), 'it can still be told');
  assert.match(one(writer.root, has('page-head__lead')).textContent, /^Archived 1 min ago by ada, read-only\./);
  const admin = await show(casePage, ctx(api, { params: { id: 'inv_1' } }));
  assert.ok(button(admin.root, 'Delete for good'));
  // An older server has no archive, so none is offered.
  const { archived_at, archived_by, evidence, ...older } = CASE;
  const old = await show(casePage, ctx({ ...api, investigation: async () => older }, { params: { id: 'inv_1' } }));
  assert.equal(button(old.root, 'Archive'), undefined);
  assert.equal(all(old.root, has('ledger')).length, 0);
});

test('cases: the archive is a list of its own', async () => {
  const { root, res } = await show(caseList, ctx({ investigations: async () => assert.fail('not the active ones'), archivedInvestigations: async () => ({ investigations: [{ ...CASE, archived_at: iso(NOW), event_count: 3 }] }), investigation: async () => CASE }, { query: { archived: '1' } }));
  assert.equal(h1(root), '1 archived case');
  assert.equal(button(root, 'New case'), undefined);
  res.cleanup();
  const { archived_at, ...older } = CASE;
  const old = await show(caseList, ctx({ archivedInvestigations: async () => ({ investigations: [older] }) }, { query: { archived: '1' } }));
  assert.equal(h1(old.root), 'No archived cases', 'a server that ignores the question does not have its open cases called archived');
  assert.match(old.root.textContent, /This server keeps no archive/);
  old.res.cleanup();
});

test('evidence ledger: all kept is one sentence; an older server says nothing', () => {
  assert.equal(W.ledgerText(W.evidenceLedger({ evidence: [KEPT(sid(1)), KEPT(sid(2))] })), 'All 2 events are kept with this case.');
  assert.equal(W.evidenceLedger({ events: [] }), null);
  assert.equal(W.evidenceLedger({ evidence: [{ event_id: 'x', state: 'fine' }] }).total, 0, 'an unknown state is not guessed at');
});

// ---- Something to send ------------------------------------------------------------

test('summary: the conclusion first, then facts, then what cannot be known; received text stays out', () => {
  const text = digestSummary(DIGEST, { conclusion: 'Not urgent.\u202e I am checking the logs.', cases: [{ title: 'Same script', status: 'open' }, { title: 'old', status: 'closed' }] });
  const lines = text.split('\n');
  assert.equal(lines[0], 'Not urgent.  I am checking the logs.');
  assert.equal(lines[2], 'In the last 24 hours our decoys recorded 6,978 events from 359 addresses.');
  assert.equal(lines[3], '- 76 used a planted credential on another decoy.');
  assert.match(text, /Being looked into: “Same script”\./);
  assert.ok(text.includes(REAL_SYSTEMS));
  assert.ok(!text.includes('onerror'));
  assert.ok(text.length < 900, 'short enough for a message');
  const c = caseSummary({ ...CASE, events: [event(1, { source: EVIL })], summary: { ...CASE.summary, sources: 1 } }, { conclusion: '' });
  assert.match(c, /^Case “Case 1”: open, high priority\./);
  assert.match(c, /3 events from 1 address,/);
  assert.match(c, /It sent a planted credential back\./);
  assert.ok(!c.includes('onerror'), 'a source that is not an address is counted, not quoted');
  assert.match(caseSummary({ ...CASE, events: [event(1)], summary: { ...CASE.summary, sources: 1 } }), /from 192\.0\.2\.1,/);
  assert.equal(lastConclusion({ notes: [{ time: iso(NOW), text: 'Opened from session abc (source x).' }] }), '', 'the server’s first note is nobody’s conclusion');
  assert.equal(lastConclusion({ notes: [{ time: iso(NOW - 9), text: 'early' }, { time: iso(NOW), text: 'late' }] }), 'late');
});

test('files: what is in them and what was left out is said, and a refusal offers what works', async () => {
  const facts = downloadFacts(new Map(Object.entries({ 'X-AegisMesh-Indicators': '358', 'X-AegisMesh-Excluded-Addresses': '3', 'X-AegisMesh-Excluded-Reasons': 'loopback 1, private 2' })));
  assert.equal(savedText({ name: 'f.txt', ...facts }, 'txt'), 'Saved f.txt, 358 addresses. Left out: 1 of this machine, 2 on private networks.');
  assert.equal(savedText({ name: 'f.txt', ...downloadFacts(new Map([['X-AegisMesh-Excluded-Addresses', '1'], ['X-AegisMesh-Excluded-Reasons', '<img>']])) }, 'txt'), 'Saved f.txt. Left out: 1 address.');
  const c = ctx({ exportIndicators: async (scope, fmt) => { assert.deepEqual([scope, fmt], [{ window: '24h' }, 'stix']); throw new ApiError(503, 'unavailable', 'indicator download exceeds limits'); }, exportEvents: async () => { throw new ApiError(503, 'unavailable', ''); } });
  const panel = downloadActions(c, { scope: { window: '24h' }, covers: 'everyone', wide: true });
  assert.match(panel.textContent, /Those of this machine and of private networks are left out/);
  button(panel, 'STIX 2.1').dispatch('click');
  await settle();
  assert.match(one(panel, has('downloads__status')).textContent, /nothing was saved\. The address list and the CSV hold the same addresses/);
  button(panel, 'CEF').dispatch('click');
  await settle();
  assert.match(one(panel, has('downloads__status')).textContent, /Choose a shorter window/);
  const own = downloadActions(c, { scope: { session: 'x' }, covers: 'this visit', source: '127.0.0.1' });
  assert.equal(button(own, 'Address list'), undefined);
  assert.match(own.textContent, /this one is the machine’s own/);
  assert.match(downloadActions(ctx({}, { can: () => false }), { scope: {} }).textContent, /Your role cannot download files/);
});

test('inbox: a notice that keeps counting carries the time of the latest, and opens the list of them', () => {
  const raw = (n, o) => ({ id: `ntf_${n.toString(16).padStart(16, '0')}`, kind: 'honeytoken_replay', severity: 'critical', title: 't', created_at: iso(NOW - 20 * 3600e3), link: { route: 'event', id: sid(1) }, ...o });
  const many = normalizeNotification(raw(1, { updated_at: iso(NOW - 60e3), group_count: 172, overflow: true }));
  const lone = normalizeNotification(raw(2, { created_at: iso(NOW - 3600e3) }));
  assert.equal(many.last_at, iso(NOW - 60e3));
  assert.equal(many.href, '#/events?rule=HT-001');
  assert.equal(lone.href, `#/events/${sid(1)}`);
  assert.deepEqual(groupByDay([lone, many], NOW).flatMap((d) => d.items.map((x) => x.id)), [many.id, lone.id]);
});

test('was anything real reached: asked on the Field and answered with what is known', async () => {
  const { root } = await show(field, ctx({ overview: async () => OV, visitGroups: async () => GROUPS }));
  const real = one(root, has('real'));
  assert.match(real.textContent, /Was anything real reached\?.*AegisMesh cannot tell you\./);
  assert.ok(hrefs(real).includes('#/guide?t=realsystems'));
  assertEvidence(Object.assign((await show(sources, ctx({ sources: async (q) => ({ sort: q.sort, total: 1, sources: [{ source: EVIL, kinds: [] }] }) }))).root));
});

// ---- Decisions that cannot be undone are taken on what is true now -----------------

// Dialogs open for real enough to be read and answered.
async function withDialogs(run) {
  const dialogs = [];
  const was = doc.body.appendChild;
  doc.body.appendChild = function appendChild(n) { if (n.tagName === 'dialog') { n.showModal = () => {}; n.close = () => n.dispatch('close'); dialogs.push(n); } return was.call(this, n); };
  try { await run(dialogs); } finally { doc.body.appendChild = was; }
}
const detachOf = (root, id) => all(root, (n) => n.tagName === 'button' && n.getAttribute('aria-label') === `Detach event ${id}`)[0];
const withState = (id, o, base = CASE) => ({ ...base, evidence: base.evidence.map((e) => (e.event_id === id ? KEPT(id, o) : e)) });
const caseCtx = (first, now, o = {}) => {
  const removed = [];
  const c = ctx({ investigation: async () => first, investigationNow: now, events: async () => ({ total_matched: 0 }), assignees: async () => ({ assignees: [] }), detachEvent: async (id, e) => { removed.push(e); return { ...first, event_ids: first.event_ids.filter((x) => x !== e) }; }, ...o }, { params: { id: 'inv_1' } });
  return { c, removed };
};

test('detach: a copy stored after the page opened is asked about, and the words beside it change with it', async () => {
  const stored = withState(sid(2), {});
  await withDialogs(async (dialogs) => {
    // The server's record of the moment still says "indexed": only what the
    // retry brought back can tell the page that a copy exists now.
    const { c, removed } = caseCtx(CASE, async () => assert.fail('the page already knows'), { attachEvent: async () => stored });
    const { root } = await show(casePage, c);
    assert.equal(all(root, has('chip--ev-indexed')).length, 1);
    button(root, 'Try to keep copies again').dispatch('click');
    await settle();
    assert.equal(all(root, has('chip--ev-indexed')).length, 0, 'the mark and the decision come from one record');
    detachOf(root, sid(2)).dispatch('click');
    await settle();
    assert.equal(dialogs.length, 1);
    assert.match(dialogs[0].textContent, /Detach this event\?/);
    assert.deepEqual(removed, [], 'nothing is removed before the answer');
  });
});

test('detach: the record changed on the server between loading and clicking', async () => {
  await withDialogs(async (dialogs) => {
    const { c, removed } = caseCtx(CASE, async () => withState(sid(2), {}));
    const { root } = await show(casePage, c);
    detachOf(root, sid(2)).dispatch('click');
    await settle();
    assert.equal(dialogs.length, 1, 'the server’s word wins over what the page believed');
    assert.deepEqual(removed, []);
    assert.equal(all(root, has('chip--ev-indexed')).length, 0);
  });
});

test('detach: without a question only while the server still says there is no copy', async () => {
  await withDialogs(async (dialogs) => {
    const sure = caseCtx(CASE, async () => CASE);
    const page = await show(casePage, sure.c);
    detachOf(page.root, sid(2)).dispatch('click');
    await settle();
    assert.equal(dialogs.length, 0);
    assert.deepEqual(sure.removed, [sid(2)]);
    // Unreadable, unknown, missing or older: it asks.
    const { evidence, ...older } = CASE;
    const cases = [
      ['the case could not be read again', CASE, async () => { throw new ApiError(0, 'unavailable', ''); }],
      ['a state this console does not know', withState(sid(2), { state: 'parked' }), async () => CASE],
      ['no entry for the event', { ...CASE, evidence: [] }, async () => CASE],
      ['a server that predates kept evidence', older, undefined],
    ];
    for (const [why, first, now] of cases) {
      const { c, removed } = caseCtx(first, now);
      const { root } = await show(casePage, c);
      const before = dialogs.length;
      detachOf(root, sid(2)).dispatch('click');
      await settle();
      assert.equal(dialogs.length, before + 1, why);
      assert.deepEqual(removed, [], why);
    }
    assert.match(dialogs.at(-1).textContent, /can be attached again only while the console can still read it/, 'and says nothing of copies a server does not keep');
  });
});

test('delete a case: what will be lost is counted now, not when the page opened; a restored one is left alone', async () => {
  const archived = { ...CASE, archived_at: iso(NOW - 60e3), archived_by: 'ada' };
  await withDialogs(async (dialogs) => {
    const grown = { ...withState(sid(2), {}, archived), notes: [{ time: iso(NOW), author: 'ada', text: 'x' }] };
    const one1 = await show(casePage, caseCtx(archived, async () => grown).c);
    button(one1.root, 'Delete for good').dispatch('click');
    await settle();
    assert.match(dialogs[0].textContent, /The copies of 2 events kept with it and 1 note will be destroyed/);
    for (const now of [async () => CASE, async () => { throw new ApiError(503, 'unavailable', ''); }]) {
      const { c } = caseCtx(archived, now);
      const { root } = await show(casePage, c);
      button(root, 'Delete for good').dispatch('click');
      await settle();
    }
    assert.equal(dialogs.length, 1, 'restored, or unreadable: no question, and nothing deleted');
  });
});

test('event log: a marked address uses a word that fits, and says the whole of it to a screen reader', async () => {
  const { sourceName } = await import('../static/assets/js/ui/components.js');
  const chip = one(sourceName('127.0.0.1', { brief: true }), has('chip--scope'));
  assert.equal(chip.children[0].getAttribute('aria-hidden'), 'true');
  assert.equal(chip.children[0].textContent, 'Local');
  assert.equal(chip.children[1].textContent, 'This machine');
  assert.match(chip.getAttribute('title'), /^This machine\. A loopback address/);
  for (const s of Object.values(SCOPES)) assert.ok(s.brief.length <= 8, `${s.brief} has to fit a log row`);
});
