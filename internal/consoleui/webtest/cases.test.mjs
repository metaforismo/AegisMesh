// Cases: the list with a case in short beside it, the case's own page (what
// is new, what is known, what to do next, what people wrote), the inbox as a
// queue, and recommendations.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, view, ctx, all, one, has, tag, h1, hrefs, settle, press, assertEvidence, event, sid, iso, missing, NOW, EVIL } from './screendom.mjs';

const W = await import('../static/assets/js/lib/workspace.js');
const { createInbox } = await import('../static/assets/js/lib/notify.js');
const { default: list } = await import('../static/assets/js/screens/investigations.js');
const { default: page } = await import('../static/assets/js/screens/investigation.js');
const { default: inboxScreen, inboxTitle } = await import('../static/assets/js/screens/inbox.js');
const { default: recsScreen } = await import('../static/assets/js/screens/recommendations.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return { root, res: res || {} }; };
const button = (root, text) => all(root, (n) => n.tagName === 'button' && n.textContent === text)[0];
const brief = (n, o = {}) => ({ id: `inv_${n}`, title: `Case ${n}`, status: 'open', priority: 'medium', assignee: null, event_count: 2, max_severity: 'high', created_by: 'ana', created_at: iso(NOW - 86400e3), updated_at: iso(NOW - n * 60e3), ...o });
const full = (n, o = {}) => ({ ...brief(n), event_ids: [sid(1), sid(4), sid(99)], events: [event(1, { source: EVIL, summary: EVIL, rule_ids: ['PI-001'], severity: 'high' }), event(4, { source: EVIL })], notes: [{ id: 'a', time: iso(NOW - 7200e3), author: 'ada', text: 'Looked at it.' }], activity: [{ at: iso(NOW - 86400e3), kind: 'created', actor_id: 'cfg:ana', actor_name: 'ana', detail: '' }], origin: null, ...o });

test('cases: work not closed is the answer; order is status, priority, latest', async () => {
  const cases = [brief(1, { status: 'closed' }), brief(2), brief(3, { priority: 'high', assignee: 'cfg:ana' }), brief(4, { status: 'monitoring' })];
  assert.deepEqual(W.orderCases(cases).map((i) => i.id), ['inv_3', 'inv_2', 'inv_4', 'inv_1']);
  assert.equal(W.casesAnswer(cases, 'cfg:ana'), '3 open cases, 1 assigned to you');
  assert.equal(W.casesAnswer([brief(1, { assignee: 'x' })], 'cfg:ana'), '1 open case, not assigned to you');
  assert.equal(W.casesAnswer(cases.map(({ assignee, ...i }) => i), 'cfg:ana'), '3 open cases', 'an older server knows no assignee');
  assert.equal(W.casesAnswer([]), 'No cases yet');
  const { root, res } = await show(list, ctx({ investigations: async () => ({ investigations: cases }), investigation: async () => full(3), events: async (f) => { assert.equal(f.source, EVIL); assert.ok(Date.parse(f.since) > Date.parse(event(1).time)); return { events: [], total_matched: 93 }; } }, { path: 'investigations' }));
  assert.equal(h1(root), '3 open cases, 1 assigned to you');
  assert.deepEqual(all(root, has('cases__head')).map((n) => n.textContent), ['Open2', 'Monitoring1', 'Closed1']);
  const pane = one(root, has('pane'));
  assert.match(pane.textContent, /3 events from 1 source|2 events from 1 source/);
  assert.match(pane.textContent, /93newer events from/);
  assertEvidence(pane);
  assert.match(pane.textContent, /Looked at it\./);
  res.cleanup();
});

test('cases: a role that may not change them gets no button; no match offers the way back', async () => {
  const { root, res } = await show(list, ctx({ investigations: async () => ({ investigations: [brief(2)] }) }, { query: { status: 'closed' }, can: () => false }));
  assert.equal(all(root, (n) => n.tagName === 'button' && /New/.test(n.textContent)).length, 0);
  assert.match(root.textContent, /No case matches/);
  assert.ok(hrefs(root).includes('#/investigations?assignee=anyone'));
  res.cleanup();
});

test('case: what is new, what is known, what to do next; a change is undone when it is refused', async () => {
  const saved = [];
  const c = ctx({
    investigation: async () => full(3), events: async () => ({ total_matched: 7 }), rules: async () => ({ rules: [{ id: 'PI-001', guidance: 'Read the arguments.' }, { id: 'ZZ-1', guidance: 'Not in this case.' }] }),
    assignees: async () => ({ assignees: [] }), updateInvestigation: async (id, body) => { saved.push(body); if (body.status) throw new Error('nope'); return full(3, { assignee: 'cfg:ana' }); }, addNote: async () => full(3),
  }, { params: { id: 'inv_3' } });
  const { root } = await show(page, c);
  assert.equal(h1(root), 'Case 3');
  assert.match(root.textContent, /7newer events from/);
  assert.match(root.textContent, /PI-001Read the arguments\./);
  assert.doesNotMatch(root.textContent, /Not in this case/);
  assertEvidence(root);
  assert.equal(all(root, has('visit__step')).length, 2, 'the attached evidence, drawn');
  assert.match(root.textContent, /1 event can no longer be read here/);
  assert.equal(all(root, (n) => n.tagName === 'button' && n.textContent === 'Detach').length, 3);
  // The next step does its thing in place.
  button(root, 'Assign it to me').dispatch('click');
  await settle();
  assert.deepEqual(saved, [{ assignee: 'cfg:ana' }]);
  assert.equal(button(root, 'Assign it to me'), undefined);
  button(root, 'Closed').dispatch('click');
  await settle();
  assert.equal(button(root, 'Open').getAttribute('aria-pressed'), 'true', 'refused: back to what the server holds');
});

test('case: read-only shows words, not controls; an older server shows what it has', async () => {
  const { activity, assignee, origin, ...old } = full(3);
  const { root } = await show(page, ctx({ investigation: async () => old, events: missing, rules: missing }, { params: { id: 'inv_3' }, can: () => false }));
  assert.equal(all(root, tag('textarea')).length, 0);
  assert.equal(all(root, tag('select')).length, 0);
  assert.equal(all(root, (n) => n.tagName === 'button' && n.textContent === 'Detach').length, 0);
  assert.match(root.textContent, /Newer events could not be read/);
  assert.doesNotMatch(root.textContent, /Assigned to/);
});

test('coming back: only what others did since is news; the memory is ids and times, bounded', () => {
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  assert.equal(W.writeCaseSeen(storage, 'cfg:ana', 'inv_1', iso(NOW)), true);
  assert.equal(W.writeCaseSeen(storage, 'cfg:ana', '../x y', iso(NOW)), false);
  assert.equal(W.writeCaseSeen(storage, '', 'inv_1', iso(NOW)), false, 'nobody in particular is not remembered');
  assert.deepEqual(W.readCaseSeen(storage, 'cfg:ana'), { inv_1: iso(NOW) });
  assert.deepEqual(W.readCaseSeen(storage, 'acc_7k2m9q4wz1'), {}, 'a colleague signing in on the same browser has never been here');
  W.writeCaseSeen(storage, 'acc_7k2m9q4wz1', 'inv_2', iso(NOW));
  assert.deepEqual(W.readCaseSeen(storage, 'cfg:ana'), { inv_1: iso(NOW) }, 'one account does not write over another');
  for (let i = 0; i < 250; i++) W.writeCaseSeen(storage, 'cfg:ana', `c${i}`, iso(NOW));
  assert.equal(Object.keys(W.readCaseSeen(storage, 'cfg:ana')).length, 200);
  for (let i = 0; i < 12; i++) W.writeCaseSeen(storage, `acc_account${i}`, 'inv_1', iso(NOW));
  assert.equal(Object.keys(JSON.parse(store.get(W.SEEN_KEY))).length, 8, 'and the accounts are bounded');
  store.set(W.SEEN_KEY, JSON.stringify({ inv_1: iso(NOW) }));
  assert.deepEqual(W.readCaseSeen(storage, 'cfg:ana'), {}, 'the shape kept before accounts were told apart is dropped');
  store.set(W.SEEN_KEY, '[1,2]');
  assert.deepEqual(W.readCaseSeen(storage, 'cfg:ana'), {});
  const since = iso(NOW - 3600e3);
  const me = { meId: 'cfg:ana', meName: 'ana' };
  assert.equal(W.isNews({ type: 'note', at: iso(NOW), author: 'ada' }, since, me), true);
  assert.equal(W.isNews({ type: 'note', at: iso(NOW), author: 'ana' }, since, me), false);
  assert.equal(W.isNews({ type: 'activity', at: iso(NOW - 7200e3), actorId: 'cfg:ada' }, since, me), false);
  assert.equal(W.isNews({ type: 'note', at: iso(NOW), author: 'ada' }, '', me), false, 'the first visit has no news');
});

test('next steps: only what the record supports', () => {
  const keys = (inv, o) => W.nextSteps(inv, { canWrite: true, meId: 'cfg:ana', ...o }).map((x) => x.key);
  assert.deepEqual(keys({ status: 'open', assignee: null, notes: [] }), ['take', 'note']);
  assert.deepEqual(keys({ status: 'open', assignee: 'x', notes: [{}] }), ['watch']);
  assert.deepEqual(keys({ status: 'open', assignee: 'x', notes: [{ text: 'Opened from session abc (source x).' }] }), ['note'], 'the server’s own first note is nobody’s finding');
  assert.deepEqual(keys({ status: 'monitoring', assignee: 'x', notes: [{}] }, { fresh: null }), [], 'unknown is not nothing');
  assert.deepEqual(keys({ status: 'monitoring', assignee: 'x', notes: [{}] }, { fresh: 0 }), ['close']);
  assert.deepEqual(keys({ status: 'closed', notes: [] }, { fresh: 3 }), ['reopen']);
  assert.deepEqual(keys({ status: 'open', assignee: null, notes: [] }, { canWrite: false }), []);
  const t = W.evidenceTrack({ source: 's', events: [event(1), event(4)] });
  assert.deepEqual(t.timeline.map((e) => [e.event_id, e.gap_ms]), [[sid(4), null], [sid(1), 180e3]]);
  assert.equal(t.actor, undefined, 'no reading is claimed for a hand-picked set');
});

const ntf = (n, o = {}) => ({ id: `ntf_${n.toString(16).padStart(16, '0')}`, kind: 'critical_observation', severity: 'high', title: `Notice ${n}`, summary: 'PI-001 on web.', created_at: iso(NOW - n * 60e3), read: false, link: { route: 'event', id: sid(n) }, group_count: 1, ...o });
const box = (items) => {
  const read = [];
  const api = { notifications: async () => ({ items, unread: items.filter((x) => !x.read).length, next_cursor: '' }), markNotificationsRead: async ({ ids }) => { read.push(...ids); return {}; }, event: async (id) => ({ summary: event(1, { id, summary: EVIL }), integrity: { verified: true }, findings: [], related: [], investigations: [] }) };
  return { api, read };
};

test('inbox: j previews without marking, x marks and goes to the next unread, following marks', async () => {
  const items = [ntf(1), ntf(2, { read: true }), ntf(3), ntf(4)];
  const { api, read } = box(items);
  const c = ctx(api, { path: 'inbox', inbox: createInbox({ api }) });
  const { root, res } = await show(inboxScreen, c);
  const follow = async () => { res.update({ name: 'inbox', path: 'inbox', query: { open: /open=([^&]+)/.exec(globalThis.location.hash)?.[1] || '' }, params: {} }); await settle(); };
  assert.equal(h1(root), '3 unread notices');
  assert.match(one(root, has('pane')).textContent, /Notice 1/);
  assertEvidence(one(root, has('pane')));
  assert.deepEqual(read, [], 'opening the page reads nothing');
  press('j');
  await follow();
  assert.deepEqual(read, [], 'passing over a notice does not mark it');
  press('k');
  await follow();
  press('x');
  await follow();
  assert.deepEqual(read, [items[0].id]);
  assert.match(globalThis.location.hash, new RegExp(items[2].id), 'past the one already read');
  assert.equal(h1(root), '2 unread notices');
  // A click on a row changes the address by itself: that is reading it.
  res.update({ name: 'inbox', path: 'inbox', query: { open: items[3].id }, params: {} });
  await settle();
  assert.deepEqual(read, [items[0].id, items[3].id]);
  assert.equal(all(root, has('notify-item')).length, 4);
  res.cleanup();
});

test('inbox: a target that aged out leaves the notice; empty says which empty', async () => {
  const { api } = box([ntf(1)]);
  api.event = missing;
  const { root, res } = await show(inboxScreen, ctx(api));
  assert.match(one(root, has('pane')).textContent, /The event is no longer in the index\. The notice stays\./);
  res.cleanup();
  const none = await show(inboxScreen, ctx(box([]).api));
  assert.equal(h1(none.root), 'No notices yet');
  none.res.cleanup();
  const filtered = await show(inboxScreen, ctx(box([ntf(1)]).api, { query: { severity: 'critical' } }));
  assert.match(filtered.root.textContent, /0 of 1 loaded are critical or above/);
  assert.match(filtered.root.textContent, /Nothing here matches/);
  filtered.res.cleanup();
  assert.equal(inboxTitle(0, true), 'Nothing unread');
});

const rec = (n, o = {}) => ({ id: `rec_${n}`, classification: 'canary_invocation', sensor_id: 'web', sensor_kind: 'http', summary: 'a canary was observed', operator_review: 'Confirm the decoy is isolated.', next_steps: ['Open the evidence.', 'Compare sources.'], false_positive_notes: ['Scanners do this.'], rule_ids: ['PI-001'], conflicts: [], evidence: [{ event_id: sid(n), payload_sha256: 'ab', verification: 'payload_hash_consistent', integrity_scope: 'observation_payload_only' }], ...o });
test('recommendations: distinct ones counted, never the capped number as a total; the events are shown', async () => {
  const recs = [...Array.from({ length: 19 }, (_, i) => rec(i + 1)), rec(20, { sensor_id: 'correlate', sensor_kind: 'correlation', classification: 'correlation_signal', summary: 'linked' })];
  const c = ctx({ recommendations: async () => ({ recommendations: recs, mode: 'dry_run' }), event: async (id) => ({ summary: event(1, { id, summary: EVIL }) }) }, { path: 'recommendations' });
  const { root, res } = await show(recsScreen, c);
  assert.equal(h1(root), '2 things to review, from the newest 20 proposals');
  assert.equal(all(root, has('vrow')).length, 2);
  const pane = one(root, has('pane'));
  assert.match(pane.textContent, /What to checkConfirm the decoy is isolated\.Open the evidence\.Compare sources\./);
  assert.match(pane.textContent, /proposed 19 times/);
  assert.equal(all(pane, has('lrow')).length, 6);
  assertEvidence(pane);
  assert.doesNotMatch(one(root, has('vrows')).textContent, /correlate/, 'the engine is not a place');
  res.cleanup();
  view.wide = false;
  const phone = await show(recsScreen, c);
  assert.equal(all(phone.root, tag('details')).filter(has('recfold')).length, 2, 'no page of their own: they open in place');
  phone.res.cleanup();
  view.wide = true;
  assert.equal(h1((await show(recsScreen, ctx({ recommendations: async () => ({}) }))).root), 'Nothing to review');
});
