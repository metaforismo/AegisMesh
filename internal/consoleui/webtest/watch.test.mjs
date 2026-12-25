// Watch: the event log with its pane, live mode that never moves a line
// someone is reading, and one event's page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, view, ctx, all, one, has, tag, h1, hrefs, settle, press, listening, assertEvidence, event, visit, sid, iso, missing, NOW, EVIL } from './screendom.mjs';

const { default: events } = await import('../static/assets/js/screens/events.js');
const { default: eventScreen } = await import('../static/assets/js/screens/event.js');
const { eventLog } = await import('../static/assets/js/ui/eventlog.js');

const detail = (s, extra = {}) => ({ summary: s, envelope: { payload: s.summary }, integrity: { verified: true, algorithm: 'sha256' }, findings: [], related: [], investigations: [], ...extra });
const api = (list, extra = {}) => ({ events: async () => ({ events: list, total_matched: list.length, next_cursor: '' }), sensors: async () => ({ sensors: [{ id: 'web', kind: 'http' }] }), event: async (id) => detail(list.find((e) => e.id === id) || event(1)), ...extra });
const make = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return { root, res: res || {} }; };

test('events: the server’s total in the title, one line per event under its day, the first beside the list', async () => {
  const list = [event(1, { summary: EVIL, severity: 'high', source: EVIL }), event(2), event(60 * 24 * 3)];
  const { root, res } = await make(events, ctx(api(list, { events: async () => ({ events: list, total_matched: 1805, next_cursor: 'c' }) }), { path: 'events' }));
  assert.equal(h1(root), '1,805 events stored');
  assert.equal(all(root, has('lrow')).length, 3);
  assert.ok(all(root, has('log__day')).length >= 2, 'days are named');
  assertEvidence(root);
  assert.equal(all(root, (n) => has('lrow')(n) && has('is-open')(n)).length, 1);
  assert.match(one(root, has('pane')).textContent, /used web/);
  assert.equal(all(root, (n) => n.getAttribute('data-row-link') !== null)[1].getAttribute('href'), `#/events?event=${sid(2)}`, 'wide: beside the list, kept in the address');
  res.cleanup();
  assert.equal(listening('keydown'), 0, 'nothing keeps listening');
});

test('events: on a narrow screen a line leads to the event, and an old ?event= link follows it there', async () => {
  view.wide = false;
  const c = ctx(api([event(1)]), { path: 'events', query: { event: sid(1) } });
  const { root, res } = await make(events, c);
  assert.equal(one(root, (n) => n.hasAttribute('data-row-link')).getAttribute('href'), `#/events/${sid(1)}`);
  assert.equal(globalThis.location.hash, `#/events/${sid(1)}`);
  res.cleanup();
  view.wide = true;
});

test('events: j and k move the choice, o opens the page, and a tampered id is ignored', async () => {
  const c = ctx(api([event(1), event(2)]), { path: 'events', query: { event: '../../etc' } });
  const { root, res } = await make(events, c);
  assert.match(one(root, (n) => has('lrow')(n) && has('is-open')(n)).getAttribute('data-id'), new RegExp(sid(1)));
  press('j');
  assert.equal(globalThis.location.hash, `#/events?event=${sid(2)}`);
  res.update({ name: 'events', path: 'events', query: { event: sid(2) }, params: {} });
  await settle();
  press('o');
  assert.deepEqual(c.went, [`#/events/${sid(2)}`]);
  res.cleanup();
});

test('events: filters are chips on one line; empty says which kind of empty it is', async () => {
  const none = { events: async () => ({ events: [], total_matched: 0 }) };
  const { root, res } = await make(events, ctx(api([], none), { query: { source: EVIL, severity: 'high', since: 'nope' } }));
  assert.equal(h1(root), 'No events match these filters');
  assert.equal(all(root, has('fchip')).length, 2);
  assertEvidence(root);
  assert.match(root.textContent, /Not a valid filter: since/);
  res.cleanup();
  const first = await make(events, ctx(api([], none)));
  assert.equal(h1(first.root), 'No events stored yet');
  assert.ok(hrefs(first.root).includes('#/events?live=1'));
  first.res.cleanup();
});

test('events: live lines wait while anything would move under the reader, and are counted', async () => {
  let source = null;
  globalThis.EventSource = class { constructor(url) { this.url = url; this.h = {}; source = this; } addEventListener(t, fn) { this.h[t] = fn; } close() {} };
  globalThis.requestAnimationFrame = (fn) => setTimeout(fn, 0);
  const { root, res } = await make(events, ctx(api([event(5)], { session: async () => ({}) }), { query: { live: '1' } }));
  const send = async (n) => { const ev = { data: JSON.stringify(event(n, { time: iso(NOW) })) }; (source.h.observation || source.onmessage)?.(ev); await settle(); await settle(); };
  source.onopen?.();
  await send(101);
  assert.equal(all(root, has('lrow')).length, 2, 'nobody is reading: the line arrives');
  const log = one(root, has('log'));
  log.dispatch('pointerenter', { pointerType: 'mouse' });
  await send(102);
  await send(102);
  assert.equal(all(root, has('lrow')).length, 2, 'the pointer is on the log: it waits');
  assert.match(one(root, has('livebar')).textContent, /Show 1 new/, 'the same event twice counts once');
  assert.match(h1(root), /^3 events stored/, 'the total includes what waits');
  log.dispatch('pointerleave', {});
  assert.equal(all(root, has('lrow')).length, 3);
  assert.equal(all(root, has('lrow'))[0].getAttribute('data-id').includes(sid(102)), true, 'newest first');
  res.cleanup();
});

test('log: grows at both ends, drops its oldest, keeps one heading a day, says seeded once', () => {
  const mix = [];
  const log = eventLog([event(1, { synthetic: true }), event(2, { synthetic: true })], { onMix: (x) => mix.push(x) });
  assert.equal(mix.at(-1), true);
  assert.ok(has('log--seeded')(log.el));
  log.prepend([event(0)]);
  assert.equal(mix.at(-1), false, 'one observed event among them: the rows say which');
  log.append([event(60 * 24 * 9)]);
  const days = all(log.el, has('log__day')).length;
  assert.equal(log.trim(3), 1);
  assert.equal(all(log.el, has('log__day')).length, days - 1, 'a day without events loses its heading');
  assert.deepEqual(log.ids, [0, 1, 2].map(sid));
});

test('event: who did what as the title, the words as received, and its place in the visit', async () => {
  const s = event(7, { source: EVIL, summary: EVIL, classification: 'canary_invocation', severity: 'critical', rule_ids: ['PI-001'] });
  const timeline = [1, 7, 9].map((n, i) => ({ event_id: sid(n), node_id: 'local', time: iso(NOW + i * 1000), gap_ms: i ? 1000 : null, sensor: 'web', kind: 'http', classification: 'interaction', rule_ids: [], summary: 'x' }));
  const { root } = await make(eventScreen, ctx({ event: async () => detail(s, { session_id: sid(50), findings: [{ rule_id: 'PI-001', severity: 'critical', confidence: 'high', reason: 'Static text' }] }), attackSession: async () => ({ ...visit(50), timeline, event_count: 3, phases: [] }) }, { params: { id: s.id } }));
  assert.match(h1(root), / touched a canary on web$/);
  assertEvidence(root);
  assert.match(one(root, has('here__where')).textContent, /^Step 2 of 3, in a visit of 60 min\.$/);
  assert.match(root.textContent, /Static text/);
  assert.ok(hrefs(root).includes('#/events?rule=PI-001'));
  assert.ok(all(root, tag('button')).some((b) => b.textContent === 'Add to investigation'));
});

test('event: without a visit, a rule or the permission it says less, never something false', async () => {
  const { root } = await make(eventScreen, ctx({ event: async () => detail(event(3), { session_id: '', integrity: { verified: false, error: EVIL } }), attackSession: missing }, { params: { id: sid(3) }, can: () => false }));
  assert.match(root.textContent, /No rule matched\. Still recorded\./);
  assert.match(root.textContent, /Hash mismatch: do not trust this record/);
  assertEvidence(root);
  assert.match(root.textContent, /Outside the newest analysed events/);
  assert.equal(all(root, has('here')).length, 0);
  assert.equal(all(root, (n) => n.tagName === 'button' && /investigation/.test(n.textContent)).length, 0);
});
