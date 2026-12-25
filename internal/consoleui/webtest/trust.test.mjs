// What stopped a second operator (contract r12): a figure says what time it
// covers, a file says what it holds before it is asked for, a case says how
// its visit reads, and a deletion says what it destroys. Also against a
// server that says none of it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, has, tag, hrefs, settle, assertEvidence, event, visit, sid, iso, missing, NOW, EVIL } from './screendom.mjs';
import { createApi } from '../static/assets/js/lib/api.js';
import { readVisitors, readPeriod, localWords } from '../static/assets/js/lib/coverage.js';
import { visitCounts, visitCountsText, readGroups, groupFacts } from '../static/assets/js/lib/visit.js';
import { readPlan, addressPlan, eventPlan, whyNot } from '../static/assets/js/lib/exportplan.js';
import { normalizeNotification } from '../static/assets/js/lib/notify.js';
import { ownExpiryOptions } from '../static/assets/js/lib/settings.js';
import * as W from '../static/assets/js/lib/workspace.js';

const { default: caseScreen } = await import('../static/assets/js/screens/investigation.js');
const { default: auditScreen } = await import('../static/assets/js/screens/audit.js');
const { default: visits } = await import('../static/assets/js/screens/sessions.js');
const { caseMark, casesOf } = await import('../static/assets/js/ui/case-mark.js');
const { downloadActions } = await import('../static/assets/js/ui/downloads.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return root; };
const button = (root, text) => all(root, (n) => n.tagName === 'button' && n.textContent === text)[0];
const DAY = 86400e3;
const PERIOD = { since: iso(NOW - 7 * DAY), until: iso(NOW), covers_since: iso(NOW - 2 * DAY), complete: false, limited_by: 'index_byte_budget', note: 'Events before a date may be missing.' };

test('visitors: the server’s total is used as it is, and its parts are never added to it', () => {
  const v = readVisitors({ total: 1076, by_severity: { critical: 392 }, only_remembered: 545, local: { this_machine: 1, other: 0, note: 'n' }, period: { ...PERIOD, complete: true, note: '' } });
  assert.deepEqual([v.total, v.gone, v.local.machine, v.period.complete], [1076, 545, 1, true]);
  assert.equal(localWords(v.local), '1 of them this machine');
  assert.equal(readVisitors(undefined), null);
  assert.match(readPeriod({ note: 'Events before 2026-12-23T15:44:11Z may be missing.' }).note, /^Events before Dec 23 .*15:44 UTC may be missing\.$/);
  assert.equal(readPeriod({ note: 'a\u202eb' }).note.includes('\u202e'), false);
});

test('counts: what AegisMesh wrote is told apart; without a split the two are named together', () => {
  assert.deepEqual(visitCounts({ event_count: 16, classification_counts: { correlation_signal: 5 } }), { events: 11, signals: 5 });
  assert.match(visitCountsText({ event_count: 16, classification_counts: { correlation_signal: 5 } }, 'HTTP'), /^11 events on HTTP, and 5 signals AegisMesh wrote about them$/);
  assert.match(visitCountsText({ event_count: 16, rule_ids: ['COR-001'] }, 'HTTP'), /^16 events and signals on HTTP$/);
  const mixed = [event(1), event(2), event(3, { classification: 'correlation_signal' })];
  assert.equal(W.tallyText(mixed, 3), '2 events and 1 signal');
  assert.equal(W.tallyText(mixed, 9), '9 events', 'some are missing, so the split is not known');
});

test('groups: the whole window counts, with how many can still be opened and how many could not be judged', () => {
  const g = readGroups({ visitors: 531, visits: 600, window_visitors: { total: 1076, by_severity: {}, only_remembered: 545, local: {}, period: PERIOD }, window_coverage: { status: 'partial', oldest_readable: PERIOD.covers_since },
    groups: [{ code: 'planted_credential_returned', visitors: 122, visits: 132, examples: [], whole_window: { visitors: 392, visits: 502, undecided: 3 } }, { code: 'canary_touched', visitors: 212, visits: 234, examples: [], whole_window: null }] });
  const whole = g.groups.find((x) => x.code === 'planted_credential_returned');
  assert.match(whole.text, /^392 /);
  assert.match(groupFacts(whole, g), /122/);
  assert.match(groupFacts(whole, g), /3 more/);
  assert.match(g.groups.find((x) => x.code === 'canary_touched').text, /^212 /);
});

const PLAN = {
  limits: { events_per_file: 16384, bytes_per_file: 67108864 },
  events: { total: 973, visitor_events: 706, tool_signals: 267, period: { ...PERIOD }, files: [{ format: 'cef', bytes: 408321, fits: true, reason: '' }, { format: 'ecs', bytes: 9e7, fits: false, reason: 'too_large' }] },
  addresses: { source_keys: 77, included: 75, not_global: 1, not_an_address: 1, not_global_reasons: { loopback: 1 }, from_memory: 20, only_remembered: 12, partly_remembered: 8, undecided: 2, period: { complete: true }, files: [{ format: 'txt', bytes: 1527, fits: true, reason: '' }] },
};
test('files: what one holds, what is left out and why a format is refused, before the click', async () => {
  const p = readPlan(PLAN);
  assert.match(addressPlan(p), /^75 addresses\. 12 of them can no longer be opened here: only a summary is remembered\. Left out: 1 of this machine, 1 source without an IP address\. 2 more could not be judged/);
  assert.match(eventPlan(p), /^706 events from visitors and 267 signals AegisMesh wrote about them\. Events before a date may be missing\.$/);
  assert.match(whyNot(p.events.files.get('ecs'), p), /16,384 events/);
  const asked = [];
  const el = downloadActions(ctx({ exportPlan: async (s) => { asked.push(s); return PLAN; }, exportEvents: missing, exportIndicators: missing }), { scope: { window: '24h' }, filters: { severity: 'critical' } });
  await settle();
  assert.deepEqual(asked, [{ window: '24h', severity: 'critical' }]);
  const ecs = all(el, (n) => n.tagName === 'button' && /ECS/.test(n.textContent))[0];
  assert.ok(ecs.disabled);
  assert.match(el.textContent, /ECS.*More than one file can hold/);
});

test('files: an older server knows no plan and no filter, and the panel says whose addresses they are', async () => {
  const asked = [];
  const el = downloadActions(ctx({ exportPlan: missing, exportEvents: missing, exportIndicators: async (s) => { asked.push(s); throw Object.assign(new Error('x'), { status: 503, code: 'unavailable' }); } }), { scope: { window: '24h' }, filters: { severity: 'critical' }, covers: 'the critical visits', coversAll: 'everybody in the last 24 hours' });
  await settle();
  assert.match(el.textContent, /everybody in the last 24 hours/);
  all(el, (n) => n.tagName === 'button' && /Address list/.test(n.textContent))[0].dispatch('click');
  await settle();
  assert.deepEqual(asked, [{ window: '24h' }]);
});

test('requests: at most six reads at a time, and one cancelled while it waits is never sent', async () => {
  let going = 0;
  let most = 0;
  const sent = [];
  const free = [];
  const api = createApi({ fetchImpl: (url) => new Promise((resolve) => {
    going++; most = Math.max(most, going); sent.push(url);
    free.push(() => { going--; resolve({ status: 200, ok: true, headers: { get: () => null }, json: async () => ({}) }); });
  }) });
  const stop = new AbortController();
  const nine = Array.from({ length: 9 }, (_, i) => api.request('GET', `/x${i}`, { signal: i === 8 ? stop.signal : undefined }).catch((e) => e.name));
  await settle();
  stop.abort();
  while (free.length) { free.shift()(); await settle(); }
  assert.equal((await Promise.all(nine)).at(-1), 'AbortError');
  assert.deepEqual([most, sent.length], [6, 8]);
});

test('notices: many in one keep their exact bounds; one of a visitor leads to that visitor', () => {
  const id = `ntf_${'0'.repeat(15)}1`;
  const many = normalizeNotification({ id, kind: 'agent_canary', severity: 'high', title: '58 times', summary: '', created_at: iso(NOW), overflow: true, group_count: 58, events: { rule: 'AGT-001', since: '2026-12-23T20:19:32.008943Z', until: '2026-12-25T06:49:45.510943Z', count: 58, source_count: 58, sources: [{ source: EVIL, events: 1 }] } });
  assert.match(decodeURIComponent(many.href), /rule=AGT-001/);
  assert.match(decodeURIComponent(many.href), /20:19:32\.008943Z/, 'the fraction decides which events are found');
  const one = normalizeNotification({ id, kind: 'honeytoken_replay', severity: 'critical', title: 'x', created_at: iso(NOW), link: { route: 'event', id: sid(1) }, source: '192.0.2.1', seen: 'before' });
  assert.deepEqual([one.source, one.before], ['192.0.2.1', true]);
});

test('own key: only the lifetimes that fit, and the rest of one’s own as a choice', () => {
  const limits = { max_key_days: 365, default_key_days: 90 };
  assert.equal(ownExpiryOptions(limits, null, NOW).rest, '');
  const o = ownExpiryOptions(limits, iso(NOW + 40 * DAY), NOW);
  assert.ok(o.presets.every((d) => d <= 40) && o.rest);
});

// ---- Cases -------------------------------------------------------------------------------

test('case marks: a role that may not read cases is told nothing; a title is only text', () => {
  assert.deepEqual(casesOf({ cases: null }, 'a'), []);
  assert.deepEqual(casesOf({}, 'a'), []);
  assert.deepEqual(casesOf({ cases: {} }, 'constructor'), []);
  const list = casesOf({ cases: { a: [{ id: 'inv_1', title: EVIL, status: 'open', events: 3 }] } }, 'a');
  const el = caseMark(list);
  assert.equal(el.getAttribute('href'), '#/investigations/inv_1');
  assert.equal(all(el, tag('img')).length, 0);
  assert.equal(caseMark(list, { linked: false }).tagName, 'span', 'no link inside a row that is one');
  assert.equal(caseMark([]), null);
});

test('visits: the one whose visitor has a case says so', async () => {
  const list = [visit(1), visit(2)];
  const root = await show(visits, ctx({ sessions: async () => ({ sessions: list, total_matched: 2, cases: { [list[0].source]: [{ id: 'inv_7', title: 'Night probe', status: 'open', events: 4 }] } }), visitGroups: missing, attackSession: missing }));
  const marks = all(root, has('casemark'));
  assert.equal(marks.length, 1);
  assert.match(marks[0].textContent, /^Open case: Night probe$/);
  const none = await show(visits, ctx({ sessions: async () => ({ sessions: list, total_matched: 2, cases: null }), visitGroups: missing, attackSession: missing }));
  assert.equal(all(none, has('casemark')).length, 0);
});

const CASE = (o = {}) => ({
  id: 'inv_3', title: 'Case 3', status: 'open', priority: 'medium', assignee: null, created_by: 'ana', created_at: iso(NOW - DAY), updated_at: iso(NOW), origin: { kind: 'session', id: sid(7) },
  event_ids: [sid(1), sid(2)], events: [event(1, { source: EVIL, summary: EVIL, severity: 'critical', rule_ids: ['HT-001'] }), event(2, { source: EVIL, classification: 'correlation_signal' })], notes: [], activity: [],
  evidence: [1, 2].map((n) => ({ event_id: sid(n), state: 'kept', indexed: true, reason: '', kept_at: iso(NOW) })),
  visit: { id: sid(7), source: EVIL, first_seen: iso(NOW - DAY), last_seen: iso(NOW - DAY + 9e3), event_count: 2, max_severity: 'critical', reading: { assessment: 'likely_automated', summary: '', basis: [] }, figures_from: 'index', visitor: { seen: 'before', first_seen: iso(NOW - 6 * DAY), visits: 3, earlier_visits: 2, previous_visit: iso(NOW - 4 * DAY) } },
  next_steps: [{ rule_id: null, text: 'Search your own logs.' }, { rule_id: 'HT-001', text: 'Look up where it was planted.' }, { rule_id: null, text: 'Write down what you found.' }], ...o,
});
const caseApi = (o, more = {}) => ({ investigation: async () => CASE(o), investigationNow: async () => CASE(o), events: async () => ({ total_matched: 0 }), rules: async () => ({ rules: [{ id: 'HT-001', guidance: 'Made in the browser.' }] }), assignees: async () => ({ assignees: [] }), ...more });

test('case: how its visit reads, its place among the others, and the server’s next steps', async () => {
  const root = await show(caseScreen, ctx(caseApi(), { params: { id: 'inv_3' } }));
  assertEvidence(root);
  assert.match(root.textContent, /1 event and 1 signal from 1 source/);
  assert.match(root.textContent, /The visit reads as automated.*A reading, not a verdict\. Its visitor had been here before.*Visit 3 of 3, the previous one was on/);
  assert.ok(hrefs(root).includes(`#/sessions/${sid(7)}`));
  assert.match(root.textContent, /Search your own logs\..*HT-001.*Look up where it was planted\..*Write down what you found\./);
  assert.doesNotMatch(root.textContent, /Made in the browser/);
  assert.match(root.textContent, /Highest severity/);
});

test('case: what is not known stays unsaid; an archived one asks nobody to write', async () => {
  const gone = await show(caseScreen, ctx(caseApi({ visit: { ...CASE().visit, id: null, reading: null, visitor: { seen: 'unknown' } } }), { params: { id: 'inv_3' } }));
  assert.match(gone.textContent, /was not worked out before its events were gone/);
  assert.doesNotMatch(gone.textContent, /been here before|first visit of this address/);
  const none = await show(caseScreen, ctx(caseApi({ visit: null, archived_at: iso(NOW), archived_by: 'ana' }), { params: { id: 'inv_3' } }));
  assert.equal(all(none, has('casevisit')).length, 0);
  assert.match(none.textContent, /Search your own logs/);
  assert.doesNotMatch(none.textContent, /Write down what you found/);
});

const openDelete = async (deletion) => {
  const before = doc.body.childNodes.length;
  const sent = [];
  const root = await show(caseScreen, ctx(caseApi({ archived_at: iso(NOW), archived_by: 'ana' }, { investigationDeletion: deletion, deleteInvestigation: async (id) => { sent.push(id); return {}; } }), { params: { id: 'inv_3' } }));
  button(root, 'Delete for good').dispatch('click');
  await settle();
  const dialog = doc.body.childNodes.slice(before).find((n) => n.tagName === 'dialog');
  assert.ok(dialog, 'it asks');
  assert.equal(sent.length, 0, 'nothing is deleted by asking');
  dialog.remove();
  return dialog;
};
test('delete: a last copy, a copy that could not be looked for and a question without an answer are equally serious', async () => {
  const base = { id: 'inv_3', as_of: iso(NOW), notes: 0, events: 2, kept_events: 2, also_elsewhere: 0, only_here: 0, unconfirmed: 0 };
  const last = await openDelete(async () => ({ ...base, only_here: 2, note: 'This case has the only copy left of 2 events.' }));
  assert.equal(all(last, has('banner--danger')).length, 1);
  assert.match(last.textContent, /only copy left of 2 events\. ?Checked /);
  const unsure = await openDelete(async () => ({ ...base, unconfirmed: 2, note: 'Treat this one as the only copy.' }));
  assert.equal(all(unsure, has('banner--danger')).length, 1);
  const busy = await openDelete(async () => { throw Object.assign(new Error('busy'), { status: 503, code: 'unavailable', retryAfter: 3 }); });
  assert.equal(all(busy, has('banner--danger')).length, 1);
  assert.match(busy.textContent, /was not checked whether other copies exist/);
  const fine = await openDelete(async () => ({ ...base, also_elsewhere: 2, note: 'An identical copy of 2 events was found.' }));
  assert.equal(all(fine, has('banner--danger')).length, 0);
  assert.match(fine.textContent, /An identical copy of 2 events was found/);
  const old = await openDelete(missing);
  assert.match(old.textContent, /An event whose only copy is in this case is lost/);
  assert.equal(W.readDeletion({ only_here: 1 }), null, 'half an answer is none');
});

test('audit: the server’s words, also for an attempt; a deleted case leads back to its visit', async () => {
  const rec = (seq, o) => ({ seq, time: iso(NOW - seq * 1e3), actor: 'ada', role: 'admin', action: 'investigation.delete', target: 'inv_3', outcome: 'ok', remote: '192.0.2.1', detail: '', hash: 'a'.repeat(64), prev_hash: '', ...o });
  const root = await show(auditScreen, ctx({ audit: async () => ({ records: [
    rec(3, { label: 'Deleted a case for good', detail: `events=16 kept_events=16 kept_bytes=1 notes=1 origin=session:${sid(7)} created=2026-12-20T07:31Z status=open priority=medium severity=critical first_event=2026-12-19T07:09Z last_event=2026-12-19T07:09Z` }),
    rec(2, { outcome: 'denied', label: 'Tried without success to delete a case for good' }),
    rec(1, { action: 'future.thing', label: '' }),
  ], next_cursor: '' }) }));
  assert.match(root.textContent, /ada tried without success to delete a case for good/);
  assert.match(root.textContent, /It held 16 events, signals included, all .*, and 1 note\. Highest severity critical\. Priority medium\./);
  assert.ok(hrefs(root).includes(`#/sessions/${sid(7)}`));
  assert.match(root.textContent, /future\.thing/);
});

test('sources: where the window is as long as the memory, a visitor of several visits is counted, not called a first visit', async () => {
  const { seenBrief, readMemory } = await import('../static/assets/js/lib/memory.js');
  const mem = readMemory({ state: 'on', complete_since: iso(NOW - 7 * DAY - 1200e3), limited_by: 'counting_start' });
  const s = { seen: 'first_time', memory: { first_seen: iso(NOW - 3 * DAY), visits: 3 } };
  assert.match(seenBrief(s, mem, NOW, iso(NOW - 7 * DAY)).text, /^3 visits since /);
  assert.equal(seenBrief(s, mem, NOW, iso(NOW - 7 * DAY)).key, 'before', 'the mark says several too');
  assert.match(seenBrief(s, mem, NOW, iso(NOW - DAY)).text, /^First visits since .*, 3 so far$/);
  assert.match(seenBrief({ ...s, memory: { ...s.memory, visits: 1 } }, mem, NOW, iso(NOW - 7 * DAY)).text, /^First visit since /);
});
