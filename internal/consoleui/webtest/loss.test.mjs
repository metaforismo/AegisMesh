// Evidence a node could not keep (GET /node, ADR-0028): what each field
// means, the line shown over every screen, and the Node page's answer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fakedom.mjs';

globalThis.document = createFakeDocument();
const { evidenceLoss, lossNotice } = await import('../static/assets/js/lib/loss.js');
const { default: node, nodeAnswer } = await import('../static/assets/js/screens/node.js');

const NODE = (o = {}) => ({
  instance: 'n1', version: { version: '1', commit: 'c', go: 'go1' }, started_at: '2026-12-20T00:00:00Z', uptime_seconds: 3600, healthy: true,
  sensors: { wanted: 4, started: 4 }, bus: { dropped_events: 0, dropped_by_class: { low: 0, high_value: 0, low_shed: 0 } },
  storage: { healthy: true, disk_low: false, segments: 1, bytes: 10, encrypted: false, retention: { max_events: 100, max_age_days: 1 } },
  index: { events: 5, capacity: 50, oldest: '2026-12-20T00:00:00Z', history: 'complete' }, console: { listen: '127.0.0.1:1', tls: false, session_ttl_seconds: 60 }, ...o,
});
const drops = (low, high_value, low_shed) => ({ dropped_events: low + high_value + low_shed, dropped_by_class: { low, high_value, low_shed } });
const render = async (n) => {
  const root = document.createElement('div');
  await node.render(root, { api: { node: async () => n, sensors: async () => ({ sensors: [{ id: 'web', state: 'running' }, { id: 'redis', state: 'failed' }] }) }, can: () => true });
  return root;
};
const h1 = (root) => root.querySelectorAll((e) => e.tagName === 'h1')[0].textContent;

test('losses are told apart by class, and an older server only has a total', () => {
  assert.equal(evidenceLoss(NODE()).state, 'none');
  const l = evidenceLoss(NODE({ bus: drops(3, 2, 5) }));
  assert.deepEqual([l.full, l.important, l.shed, l.ordinary, l.total, l.state], [3, 2, 5, 8, 10, 'past']);
  const old = evidenceLoss(NODE({ bus: { dropped_events: 7 }, storage: {} }));
  assert.deepEqual([old.split, old.total, old.diskLow], [false, 7, false]);
  assert.equal(evidenceLoss(null).state, 'none');
  assert.equal(evidenceLoss(NODE({ bus: { dropped_events: '<b>' } })).total, 0);
});

test('the line over every screen: only while something is wrong, and it says what is still kept', () => {
  assert.equal(lossNotice(NODE()), null);
  assert.equal(lossNotice(null), null);
  const now = lossNotice(NODE({ storage: { disk_low: true }, bus: drops(0, 0, 4183) }));
  assert.equal(now.level, 'now');
  assert.match(now.title, /disk is low, so ordinary events are being discarded/);
  assert.match(now.detail, /Decoy tool calls, planted credentials and high-severity events are still kept\. 4,183 discarded so far/);
  const past = lossNotice(NODE({ bus: drops(3, 0, 0) }));
  assert.equal(past.level, 'past');
  assert.notEqual(past.key, lossNotice(NODE({ bus: drops(4, 0, 0) })).key, 'a dismissed line returns when the count grows');
  assert.equal(lossNotice(NODE({ bus: drops(3, 1, 0) })).level, 'important');
});

test('node: the title answers whether anything is being lost, worst first', () => {
  assert.equal(nodeAnswer(NODE()).title, 'Healthy, and nothing was lost on the way in');
  assert.match(nodeAnswer(NODE({ storage: { disk_low: true, healthy: true }, bus: drops(0, 9, 1) })).title, /disk is low/);
  assert.match(nodeAnswer(NODE({ bus: drops(5, 9, 0) })).title, /9 important events could not be kept/);
  assert.match(nodeAnswer(NODE({ sensors: { wanted: 4, started: 3 }, healthy: false })).title, /1 decoy did not start/);
  assert.match(nodeAnswer(NODE({ bus: drops(5, 0, 0) })).title, /Healthy now, but 5 events could not be kept/);
  assert.match(nodeAnswer(NODE({ storage: { healthy: false } })).title, /storage reports a failure/);
});

test('node: each loss is printed where it happened, and what to do appears only then', async () => {
  const ok = await render(NODE());
  assert.match(ok.textContent, /None lost/);
  assert.doesNotMatch(ok.textContent, /Stop the loss/);
  const low = await render(NODE({ healthy: false, storage: { ...NODE().storage, disk_low: true }, bus: drops(212, 0, 4183) }));
  assert.match(h1(low), /ordinary events are being discarded/);
  assert.match(low.textContent, /212 lost/);
  assert.match(low.textContent, /Discarded now4,183 so far/);
  assert.match(low.textContent, /Stop the loss/);
  assert.match(low.textContent, /redis not running/);
  const cells = low.querySelectorAll((e) => e.tagName === 'th' && e.getAttribute('scope') === 'row');
  assert.deepEqual(cells.map((c) => c.childNodes[0].textContent), ['Important', 'Ordinary']);
  const old = await render(NODE({ bus: { dropped_events: 7 } }));
  assert.match(old.textContent, /All events/);
  assert.match(old.textContent, /7 lost/);
});
