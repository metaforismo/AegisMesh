// Sources, one source and techniques: totals that are the server's, visits
// drawn only where a response says they were, and what was not seen said as
// plainly as what was.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { doc, ctx, all, one, has, tag, h1, hrefs, settle, assertEvidence, visit, event, iso, missing, NOW, EVIL } from './screendom.mjs';

const { default: sources, sourcesTitle } = await import('../static/assets/js/screens/sources.js');
const { default: source } = await import('../static/assets/js/screens/source.js');
const { default: techniques, splitTechniques } = await import('../static/assets/js/screens/techniques.js');
const P = await import('../static/assets/js/lib/presence.js');

const show = async (screen, c) => { const root = doc.createElement('div'); const res = await screen.render(root, c); res?.mounted?.(); await settle(); return { root, res }; };
const src = (n, o = {}) => ({ source: `192.0.2.${n}`, events: 100 - n, canary_invocations: 0, signals: 0, max_severity: 'low', sensors: ['web'], kinds: ['http', 'correlation'], first_seen: iso(NOW - 20 * 3600e3), last_seen: iso(NOW - n * 60e3), ...o });

test('sources: the title counts every source, not the rows the server returned', async () => {
  const asked = [];
  const rows = Array.from({ length: 50 }, (_, i) => src(i + 1, i ? {} : { source: EVIL }));
  const c = ctx({ sources: async (q, cursor) => { asked.push([q, cursor]); return { sources: rows, sort: q.sort, total: 1234, by_severity: { critical: 76, high: 131 }, next_cursor: 'c2', as_of: iso(NOW) }; }, overview: async () => ({ totals: { sources: 1234 }, generated_at: iso(NOW) }), sessions: async () => ({ sessions: [visit(2, { source: '192.0.2.2' })], total_matched: 900, next_cursor: '' }) });
  const { root } = await show(sources, c);
  assert.equal(h1(root), '1,234 sources in the last 24 hours');
  assert.match(one(root, has('pager')).textContent, /Showing 50 of 1,234/);
  assertEvidence(root);
  assert.equal(all(root, has('vstrip')).length, 50);
  assert.equal(all(root, has('vstrip__mark')).length, 1, 'only a listed visit is drawn');
  assert.equal(all(root, has('vstrip__span')).length, 50, 'the rest show first to last seen');
  assert.match(one(root, has('field__note')).textContent, /Newest 1 of 900 visits drawn/);
  assert.doesNotMatch(one(root, tag('table')).textContent, /correlation/i, 'the engine is not a surface');
  // The order and the counts by severity are the server's, over the whole
  // window: the page never sorts the rows it happens to hold.
  assert.deepEqual(asked[0], [{ window: '24h', sort: 'severity' }, '']);
  assert.match(one(root, has('page-head__lead')).textContent, /^76 reached critical severity and 131 high\./);
  assert.equal(all(root, has('th-sort')).length, 0);
  all(root, (n) => n.tagName === 'button' && n.textContent === 'Load more')[0].dispatch('click');
  await settle();
  assert.equal(asked[1][1], 'c2', 'the rest is one page away');
  all(root, (n) => n.tagName === 'button' && n.textContent === 'Last seen')[0].dispatch('click');
  assert.deepEqual(c.went, ['#/sources?window=24h&sort=last_seen']);
});

test('sources: without a total it names the busiest instead of guessing one', async () => {
  const { root } = await show(sources, ctx({ sources: async () => ({ sources: [src(1, { source: EVIL })] }), overview: missing, sessions: missing }));
  assert.match(h1(root), / sent the most, 99 events$/);
  assertEvidence(one(root, tag('h1')));
  assert.equal(sourcesTitle(3, 50, 'in the last 24 hours'), null, 'a total smaller than the list is not a total');
  assert.equal(sourcesTitle(undefined, 0, 'in the last 7 days'), 'No sources in the last 7 days');
  const quiet = await show(sources, ctx({ sources: async () => ({ sources: [] }), overview: async () => ({ totals: { sources: 0 } }) }));
  assert.equal(h1(quiet.root), 'No sources in the last 24 hours');
  assert.ok(hrefs(quiet.root).includes('#/sources?window=7d&sort=severity'));
});

const S = { source: { ...src(1, { source: EVIL }), events: 227 }, events: [event(1, { summary: EVIL }), event(2)], next_cursor: '' };

test('source: its visits over time as the answer and the drawing, then every event', async () => {
  const visits = [visit(1, { source: EVIL, campaign_id: 'cmp_3f9a1c2b7d10', actor: { assessment: 'likely_automated', signals: [] } }), visit(5, { source: EVIL })];
  const c = ctx({ source: async () => S, sessions: async (q) => { assert.deepEqual(q, { window: '7d', source: EVIL }); return { sessions: visits, total_matched: 12 }; }, campaign: async () => ({ label: EVIL }) }, { params: { source: EVIL } });
  const { root } = await show(source, c);
  assert.match(h1(root), / made 12 visits in the last 7 days$/);
  assertEvidence(root);
  assert.equal(all(root, has('ttrack')).length, 2);
  assert.equal(all(root, (n) => has('ttrack')(n) && n.getAttribute('tabindex') === '0').length, 1, 'one tab stop');
  assert.match(one(root, has('field__note')).textContent, /Newest 2 of 12 visits drawn/);
  assert.equal(all(root, has('vrow')).length, 2);
  assert.equal(all(root, has('lrow')).length, 2);
  assert.match(root.textContent, /Of 2, 1 reads as automated/);
  assert.ok(hrefs(root).includes('#/campaigns/cmp_3f9a1c2b7d10'));
});

test('source: an older server without sessions answers with the events; an unknown one says so', async () => {
  const { root } = await show(source, ctx({ source: async () => S, sessions: missing }, { params: { source: EVIL } }));
  assert.match(h1(root), / sent 227 events since /);
  assert.equal(all(root, has('ttrack')).length, 0);
  const gone = await show(source, ctx({ source: async () => ({ source: {}, events: [] }), sessions: async () => ({ sessions: [], total_matched: 0 }) }, { params: { source: 'x' } }));
  assert.match(h1(gone.root), /^Nothing to read from x$/);
});

test('presence: lanes are decoys while they can be read, else surfaces; the engine is neither', () => {
  const v = [visit(1, { sensors: ['web', 'correlate'], sensor_kinds: ['http', 'correlation'] }), visit(3, { sensors: ['ssh-decoy', 'web'] })];
  const L = P.visitsLayout(v, { start: NOW - 86400e3, end: NOW, width: 800 });
  assert.deepEqual(L.lanes.map((l) => [l.key, l.visits]), [['web', 2], ['ssh-decoy', 1]]);
  assert.ok(L.tracks[0].x1 < L.tracks[1].x1, 'in time order');
  const many = P.visitsLayout([visit(1, { sensors: Array.from({ length: 12 }, (_, i) => `d${i}`) })], { start: NOW - 86400e3, end: NOW, width: 800 });
  assert.deepEqual(many.lanes.map((l) => l.key), ['http', 'ssh']);
  assert.equal(P.visitsLayout([], { start: 0, end: 1, width: 100 }).height, 0);
  assert.equal(P.stripVisits([visit(1, { first_seen: 'x' })], 0, NOW).length, 0);
  assert.equal(P.stripVisits([visit(30)], NOW - 3600e3, NOW).length, 0, 'outside the window');
});

const tech = (id, n, o = {}) => ({ id, name: `Name ${id}`, rule_ids: ['PI-001', '<bad>'], observed_event_count: n, last_seen: n ? iso(NOW - 60e3) : '', ...o });
test('techniques: seen first and longest, not seen as a list, every framework at once', async () => {
  const cov = { frameworks: [{ framework: 'mitre-attack', techniques: [tech('T1', 0), tech('T2', 5), tech('T3', 9)] }, { framework: 'mitre-atlas', techniques: [tech('AML.T1', 0)] }, { framework: 'unknown', techniques: [tech('Z', 3)] }], since: iso(NOW - 86400e3), interpretation: 'Server words.', bounds: {} };
  const { root, res } = await show(techniques, ctx({ coverage: async () => cov }, { query: { f: 'mitre-attack', t: 'T2' } }));
  assert.equal(h1(root), '2 of 4 related techniques had events');
  assert.deepEqual(all(root, has('tech')).map((n) => n.getAttribute('data-tech')), ['T3', 'T2']);
  assert.equal(one(root, has('is-target')).getAttribute('data-tech'), 'T2');
  assert.match(one(root, has('techs__quiet')).textContent, /T1Name T1/);
  assert.match(root.textContent, /not proof a technique was used/);
  assert.match(root.textContent, /Server words\./);
  assert.ok(hrefs(root).every((x) => !x.includes('bad')), 'a malformed rule id never becomes a link');
  res.update({ query: { t: '"]<x>' } });
  assert.equal(all(root, has('is-target')).length, 0, 'a tampered target is ignored');
  const none = await show(techniques, ctx({ coverage: async () => ({ frameworks: [{ framework: 'mitre-attack', techniques: [tech('T1', 0)] }] }) }));
  assert.match(h1(none.root), /^No related technique had events in the last 24 hours$/);
  assert.deepEqual(splitTechniques(null), { seen: [], quiet: [], all: [] });
});
