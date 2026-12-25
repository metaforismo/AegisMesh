// "Has this visitor been here already?" (contract r12): what is said from
// the memory of visitors, on every screen that says it, and that nothing is
// said when the memory cannot tell, is off, or belongs to an older server.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, one, has, tag, h1, hrefs, settle, assertEvidence, visit, iso, missing, NOW, EVIL } from './screendom.mjs';
import * as M from '../static/assets/js/lib/memory.js';
import * as R from '../static/assets/js/lib/route.js';
import { readGroups, digestGroups, groupFacts, whatChanged } from '../static/assets/js/lib/visit.js';

const { default: sources } = await import('../static/assets/js/screens/sources.js');
const { default: source } = await import('../static/assets/js/screens/source.js');
const { default: story } = await import('../static/assets/js/screens/session.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return root; };
const DAY = 86400e3;
const at = (days) => iso(NOW - days * DAY);
const STATUS = { state: 'on', reason: '', counting_since: at(9), complete_since: at(9), limited_by: 'counting_start', max_age_days: 30, sources: 1075, source_limit: 10000, visits_per_source: 16, evicted_sources: 0, unattributed_events: 0, gap: null };
const mem = M.readMemory(STATUS);

test('words: what is known, back to the date it is known from; else nothing', () => {
  const since = M.sinceDay(STATUS.complete_since, NOW);
  assert.equal(M.seenWords('first_time', {}, mem, NOW).text, `First visit since ${since}`);
  assert.equal(M.seenWords('before', { first: at(5), visits: 5 }, mem, NOW).text, `Seen before, first on ${M.sinceDay(at(5), NOW)}, 5 visits`);
  assert.equal(M.seenWords('before', { first: at(5), visits: 5, approx: true }, mem, NOW).text, `Seen before, first on ${M.sinceDay(at(5), NOW)}, about 5 visits`);
  assert.equal(M.seenWords('before', {}, mem, NOW).text, 'Seen before');
  for (const v of ['unknown', undefined, '', 'new', null]) assert.equal(M.seenWords(v, { first: at(5), visits: 5 }, mem, NOW), null);
  assert.equal(M.seenWords('first_time', {}, M.readMemory({ ...STATUS, complete_since: '' }), NOW), null, 'no date, no claim');
  const said = JSON.stringify([M.memoryNotes(mem, NOW), M.seenWords('first_time', {}, mem, NOW)]);
  assert.doesNotMatch(said, /never seen|brand new|new visitor/i);
});

test('state: switched off or an older server is no memory; damage is said', () => {
  for (const raw of [undefined, null, {}, { state: 'off', reason: 'disabled' }, { state: 'maybe' }]) assert.equal(M.readMemory(raw), null);
  assert.deepEqual(M.memoryNotes(null), []);
  assert.equal(M.memoryTrouble(mem), '');
  assert.match(M.memoryTrouble(M.readMemory({ ...STATUS, state: 'unsaved', reason: 'file_damaged' })), /damaged/);
  assert.equal(M.memoryTrouble(M.readMemory({ ...STATUS, reason: 'constructor' })), '', 'an unknown reason is not looked up');
});

test('split: a count divides only as far as the memory reaches', () => {
  assert.deepEqual(M.seenSplit({ first_time: 54, before: 306, unknown: 0 }, mem), { first: 54, before: 306, unknown: 0, known: true });
  assert.equal(M.unknownNote(M.seenSplit({ first_time: 1, before: 2, unknown: 0 }, mem), mem, NOW), '');
  assert.match(M.unknownNote(M.seenSplit({ first_time: 0, before: 0, unknown: 530 }, mem), mem, NOW), /^Whether any of them had been here before is not known/);
  assert.match(M.unknownNote(M.seenSplit({ first_time: 1, before: 2, unknown: 530 }, mem), mem, NOW), /^For 530 of them/);
  assert.equal(M.seenSplit({ first_time: 1, before: 1, unknown: 0 }, null), null);
  assert.equal(M.seenSplit(null, mem), null);
});

test('place: which visit this is, unless it cannot be told', () => {
  assert.match(M.visitPlace({ seen: 'before', visits: 5, earlier_visits: 4, previous_visit: at(3) }, NOW), /^Visit 5 of 5, the previous one was on /);
  assert.match(M.visitPlace({ seen: 'before', visits: 5, earlier_visits: null, previous_visit: at(3) }, NOW), /^The previous one was on /);
  assert.equal(M.visitPlace({ seen: 'first_time', visits: 1, earlier_visits: 0 }, NOW), '');
});

test('remembered visit: not read yet is not "no clear reading", and a page only where one is left', () => {
  const v = M.rememberedVisit({ first_seen: at(3), last_seen: at(2.9), event_count: 4, session_id: null, reading: null });
  assert.deepEqual([v.id, v.unread, v.oldRules], ['', true, false]);
  assert.equal(M.rememberedVisit({ first_seen: at(3), last_seen: at(2.9), reading: { assessment: 'likely_automated', current: false } }).oldRules, true);
  assert.equal(M.rememberedVisit({ first_seen: 'x', last_seen: 'y' }), null);
});

test('groups: the overall split, and what changed counts first visits, not absences', () => {
  const g = readGroups({ visitors: 3, visits: 3, seen: { first_time: 1, before: 2, unknown: 0 }, groups: [{ code: 'many_credentials_tried', visitors: 2, visits: 2, new_visitors: 2, examples: [], seen: { first_time: 1, before: 1, unknown: 0 } }], window_coverage: { status: 'full' } }, STATUS);
  assert.equal(g.seen.first, 1);
  assert.equal(g.groups[0].seen.before, 1);
  const list = whatChanged({ window: '24h', since: at(1), ov: { sources_seen: { first_time: 54, before: 306, unknown: 0 }, visitor_memory: STATUS }, digest: { new_sources: 200 } });
  assert.match(JSON.stringify(list), /for the first time since/);
});

test('digest: where the memory begins with the window, nobody is counted as a first visit', () => {
  const seen = { first_time: 520, before: 11, unknown: 0 };
  const from = (hours) => new Date(Date.parse(STATUS.complete_since) + hours * 3600e3).toISOString();
  const digest = (since) => ({ visitor_memory: STATUS, visitors: { total: 1076, period: { since, covers_since: since, complete: true } }, window_coverage: { status: 'partial', since, oldest_readable: at(20) },
    visit_groups: { visitors: 531, visits: 746, seen, groups: [{ code: 'many_credentials_tried', visitors: 108, visits: 116, new_visitors: 5, examples: [], seen: { first_time: 104, before: 4, unknown: 0 } }] } });
  const facts = (since) => { const g = digestGroups(digest(since)); return groupFacts(g.groups[0], g); };
  assert.doesNotMatch(facts(from(1)), /first time/);
  assert.match(facts(from(48)), /104 for the first time since/);
  assert.equal(digestGroups({}), null, 'an older server has no groups');
});

test('window: the one chosen goes along, where the next screen has it', () => {
  R.forgetWindow();
  R.setDefaultWindow('24h');
  assert.equal(R.carryWindow('#/sessions'), '#/sessions');
  assert.equal(R.carryWindow('#/sources?window=7d', { note: true }), '#/sources?window=7d');
  assert.equal(R.parseHash(R.carryWindow('#/sessions?severity=high')).query.window, '7d');
  assert.equal(R.parseHash(R.carryWindow('#/sessions?severity=high')).query.severity, 'high');
  assert.equal(R.carryWindow('#/sessions?window=1h'), '#/sessions?window=1h', 'a link that names one wins');
  assert.equal(R.carryWindow('#/sources?scope=remembered'), '#/sources?scope=remembered');
  assert.equal(R.carryWindow('#/campaigns'), '#/campaigns', 'a page without a window gets none');
  R.carryWindow('#/overview?window=1h', { note: true });
  assert.equal(R.carryWindow('#/digest'), '#/digest', 'the digest has no hour');
  R.forgetWindow();
  assert.equal(R.carryWindow('#/sessions'), '#/sessions');
});

test('sign-in: the page asked for, never the one somebody else had open', () => {
  assert.equal(R.pageAfterSignIn('#/investigations/abc', 'ada', 'ada'), '#/investigations/abc');
  assert.equal(R.pageAfterSignIn('#/investigations/abc', 'ada', 'bo'), '#/overview');
  assert.equal(R.pageAfterSignIn('#/sources', '', 'bo'), '#/sources');
  assert.equal(R.pageAfterSignIn('', '', 'bo'), '#/overview');
  assert.equal(R.pageAfterSignIn('#/login', '', 'bo'), '#/overview');
});

test('route: only the known values reach a request', () => {
  assert.deepEqual(R.normalizeSourceQuery({ scope: 'remembered', window: '9y', sort: 'x' }), { scope: 'remembered', window: 'all', sort: 'last_seen' });
  assert.equal(R.normalizeSourceQuery({ seen: 'unknown' }).seen, undefined);
  assert.equal(R.normalizeSessionFilters({ seen: 'first_time' }).seen, 'first_time');
});

const M1 = { source: EVIL, first_seen: at(5), last_seen: at(0.1), events: 72, signals: 0, canary_invocations: 0, visits: 3, visits_approximate: false, max_severity: 'critical', sensors: ['web'], kinds: ['http'], rule_ids: ['HT-001'] };
const row = (o = {}) => ({ source: EVIL, events: 9, first_seen: at(0.5), last_seen: at(0.1), sensors: ['web'], kinds: ['http'], canary_invocations: 0, signals: 0, max_severity: 'high', seen: 'before', indexed_events: 9, memory: M1, ...o });

test('sources: who had been here before, and a filter the server applies', async () => {
  const asked = [];
  const c = ctx({ sources: async (q) => { asked.push(q); return { sources: [row(), row({ source: '192.0.2.2', seen: 'first_time', memory: { ...M1, visits: 1 } }), row({ source: '192.0.2.3', seen: 'unknown', memory: null })], total: 3, by_severity: {}, by_seen: { first_time: 1, before: 1, unknown: 1 }, visitor_memory: STATUS, next_cursor: '', as_of: iso(NOW) }; }, overview: missing, sessions: missing }, { query: { seen: 'before' } });
  const root = await show(sources, c);
  assertEvidence(root);
  assert.equal(all(root, has('seen')).length, 2, 'nothing is said about the third');
  assert.equal(asked[0].seen, 'before');
  assert.ok(hrefs(root).some((x) => x.includes('scope=remembered')));
});

test('remembered: totals of everybody, labelled as totals; an older server says so', async () => {
  const c = ctx({ sources: async () => ({ scope: 'remembered', figures_from: 'memory', sources: [row({ indexed_events: 0 })], total: 1075, by_seen: {}, visitor_memory: STATUS, next_cursor: 'n', as_of: iso(NOW) }) }, { query: { scope: 'remembered' } });
  const root = await show(sources, c);
  assert.match(h1(root), /^1,075 visitors remembered since /);
  assert.match(one(root, tag('table')).textContent, /Events and signals/);
  assert.match(one(root, tag('table')).textContent, /Summary only/);
  assertEvidence(root);
  const refuse = async () => { throw Object.assign(new Error('unknown query parameter'), { status: 400, code: 'invalid_argument' }); };
  const old = await show(sources, ctx({ sources: refuse }, { query: { scope: 'remembered' } }));
  assert.match(old.textContent, /older than the console/);
});

test('source: one whose events are gone still has a page, and says what is not on it', async () => {
  const list = [{ first_seen: at(2), last_seen: at(1.99), event_count: 14, max_severity: 'critical', sensors: ['web'], sensor_kinds: ['http'], rule_ids: ['HT-001'], reading: { assessment: 'likely_automated', version: 1, current: false }, campaign_id: null, session_id: null }, { first_seen: at(5), last_seen: at(4.99), event_count: 4, max_severity: 'low', sensors: ['web'], sensor_kinds: ['http'], rule_ids: [], reading: null, campaign_id: null, session_id: null }];
  const body = { figures_from: 'memory', indexed_events: 0, events: [], next_cursor: '', inter_arrival: {}, source: row(), latest_visit: { seen: 'before' }, memory: { ...M1, visits: 2, visit_list: list }, visitor_memory: STATUS };
  const root = await show(source, ctx({ source: async () => body, sessions: async () => ({ sessions: [], total_matched: 0 }), campaign: missing }, { params: { source: EVIL } }));
  assert.match(h1(root), / made 2 visits since /);
  assertEvidence(root);
  assert.match(root.textContent, /can no longer be opened/);
  assert.equal(all(root, has('vrow')).length, 2);
  assert.ok(!hrefs(root).some((x) => x.startsWith('#/sessions/')), 'no link to a visit that is gone');
  assert.match(root.textContent, /Not read/);
  assert.doesNotMatch(root.textContent, /\bundefined\b|\bNaN\b|\[object/);
});

test('visit: its place among the others, drawn from the memory', async () => {
  const v = visit(1, { source: EVIL });
  const detail = { ...v, timeline: [], visitor: { seen: 'before', first_seen: at(5), visits: 2, earlier_visits: 1, previous_visit: at(5) }, memory: { ...M1, visits: 2, visit_list: [{ first_seen: v.first_seen, last_seen: v.last_seen, event_count: 9, sensors: ['web'], sensor_kinds: ['http'], rule_ids: [], reading: null, session_id: v.id }, { first_seen: at(5), last_seen: at(4.99), event_count: 4, max_severity: 'low', sensors: ['web'], sensor_kinds: ['http'], rule_ids: [], reading: null, session_id: null }] }, visitor_memory: STATUS, other_visits: { count: 0, visits: [] }, cases: [] };
  const root = await show(story, ctx({ attackSession: async () => detail }, { params: { id: v.id } }));
  assert.match(root.textContent, /Visit 2 of 2, the previous one was on /);
  assert.equal(all(root, has('history')).length > 0, true);
  assertEvidence(root);
  // The first of two: its visitor returned, and that is not left out.
  const first = await show(story, ctx({ attackSession: async () => ({ ...detail, visitor: { seen: 'first_time', first_seen: v.first_seen, visits: 2, earlier_visits: 0, previous_visit: '' } }) }, { params: { id: v.id } }));
  assert.match(first.textContent, /Visit 1 of 2, it came back later/);
  const cannot = await show(story, ctx({ attackSession: async () => ({ ...detail, visitor: { seen: 'unknown', visits: 0 }, other_visits: { count: 1, visits: [visit(2, { source: EVIL })] } }) }, { params: { id: v.id } }));
  assert.match(cannot.textContent, /It made one other visit/);
  const old = await show(story, ctx({ attackSession: async () => ({ ...v, timeline: [] }) }, { params: { id: v.id } }));
  assert.equal(all(old, has('seen')).length, 0, 'an older server: nothing is said');
});
