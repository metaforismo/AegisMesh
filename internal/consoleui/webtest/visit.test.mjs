// The words around the drawing (lib/visit.js): the field's title and lead,
// why a visit is worth a look, what changed, the story's title. Nothing is
// said that the API did not report, and received text stays evidence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as V from '../static/assets/js/lib/visit.js';
import { bidiRuns } from '../static/assets/js/lib/format.js';

const OV = {
  window: '24h', generated_at: '2026-12-21T12:00:00Z', totals: { events: 785, canary_invocation: 60, correlation_signal: 16, sources: 18 }, previous_totals: { events: 236, canary_invocation: 29, sources: 9 },
  by_severity: { critical: 40, high: 57 }, top_sources: [{ source: '<b>198.51.100.9</b>', events: 107 }], index: { events: 1787 },
};
const joined = (segs) => segs.map((s) => s.v).join('');

test('title: the count and how it compares, in words', () => {
  assert.deepEqual(V.fieldAnswer(OV, '24h'), { title: '785 events in the last 24 hours, about three times the day before', kind: 'busy' });
  const at = (cur, prev, w = '24h') => V.fieldAnswer({ totals: { events: cur }, previous_totals: { events: prev } }, w).title;
  assert.equal(at(19810, 8231), '19,810 events in the last 24 hours, more than twice the day before');
  assert.equal(at(1, 1, '1h'), '1 event in the last hour, the same as the hour before');
  assert.equal(at(50, 100, '7d'), '50 events in the last 7 days, half the week before');
  assert.equal(at(102, 100), '102 events in the last 24 hours, about the same as the day before');
  assert.equal(at(130, 100), '130 events in the last 24 hours, +30% on the day before');
  assert.equal(at(3000, 100), '3,000 events in the last 24 hours, 30 times the day before');
  assert.equal(at(5, 0), '5 events in the last 24 hours, none the day before');
  // The previous window was not reported: no comparison is made up.
  assert.equal(at(5, undefined), '5 events in the last 24 hours');
});

test('title: an empty field says which kind of empty; a missing count is not a zero', () => {
  assert.deepEqual(V.fieldAnswer({ totals: { events: 0 }, index: { events: 0 } }, '24h'), { title: 'No events recorded yet', kind: 'empty' });
  assert.equal(V.fieldAnswer({ totals: { events: 0 }, index: { events: 40 } }, '1h').title, 'No events in the last hour');
  assert.equal(V.fieldAnswer({ totals: { events: 0 } }, '24h').title, 'No events in the last 24 hours');
  assert.equal(V.fieldAnswer({}, '24h').kind, 'unknown');
});

test('lead: every clause has a number and the page behind it; the source is an evidence segment', () => {
  const lead = V.fieldLead(OV, { since: 'S' });
  assert.deepEqual(lead.map((c) => c.id), ['severity', 'canary', 'source']);
  assert.equal(joined(lead[0].segments), '40 are critical');
  assert.deepEqual(lead[0].route, { name: 'events', query: { severity: 'critical', since: 'S' } });
  assert.deepEqual(lead[2].segments.filter((s) => s.t === 'ev'), [{ t: 'ev', v: '<b>198.51.100.9</b>' }]);
  assert.ok(!lead.flatMap((c) => c.segments).some((s) => s.t !== 'ev' && s.v.includes('<b>')), 'never as interface text');
  assert.equal(joined(V.fieldLead({ by_severity: { critical: 0, high: 1 } })[0].segments), '1 is high');
  assert.deepEqual(V.fieldLead({}), []);
});

const visit = (o) => ({ id: 'a', source: '192.0.2.1', event_count: 24, duration_ms: 11674000, sensor_kinds: ['http', 'ssh'], max_severity: '', rule_ids: [], classification_counts: { interaction: 24 }, last_seen: '2026-12-21T11:00:00Z', ...o });

test('facts and readings: hedged, plural-safe, from listed fields only', () => {
  assert.equal(V.visitFacts(visit()), '24 events on HTTP and SSH over 3.2 h');
  assert.equal(V.visitFacts(visit({ event_count: 1, duration_ms: 0, sensor_kinds: ['mcp'] })), '1 event on MCP');
  assert.equal(V.visitBrief(visit()), '24 events, 2 surfaces, 3.2 h');
  // The correlation engine is listed as a kind and is not a surface.
  const signalled = visit({ sensor_kinds: ['correlation', 'http', 'ssh'], sensors: ['correlate', 'a', 'b'] });
  assert.equal(V.visitFacts(signalled), V.visitFacts(visit()));
  assert.equal(V.visitBrief(signalled), V.visitBrief(visit()));
  assert.equal(V.surfacesText(['correlation', 'http']), 'HTTP');
  assert.equal(V.surfacesText(['correlation']), 'no decoy surface');
  for (const a of ['likely_automated', 'possibly_ai_agent', 'likely_human']) assert.match(V.readingOf({ actor: { assessment: a } }).phrase, /^Reads as /);
  assert.equal(V.readingOf({}).phrase, 'No clear reading');
  const label = V.visitLabel(visit({ max_severity: 'critical' }));
  assert.match(label, /critical severity\. No clear reading\.$/);
  assert.doesNotMatch(label, /attack|incident|bot/i);
});

test('worth a look: why, most telling first; planted material before anything else', () => {
  const titles = { 'CMD-003': { title: 'shell command in tool arguments', severity: 'critical' }, 'PT-002': { title: 'path traversal', severity: 'medium' } };
  assert.deepEqual(V.visitReasons(visit({ max_severity: 'critical', rule_ids: ['CMD-003', 'PT-002'], classification_counts: { canary_invocation: 1 } }), { titles }), ['Shell command in tool arguments', 'Touched a canary']);
  assert.deepEqual(V.visitReasons(visit({ max_severity: 'critical', rule_ids: ['HT-001', 'COR-008', 'AGT-001'] })), ['Used a planted credential on another decoy', 'Followed an instruction planted in a decoy'], 'the replay is said once');
  // A rule below the visit's own severity is not offered as the reason for it.
  assert.deepEqual(V.visitReasons(visit({ max_severity: 'critical', rule_ids: ['PT-002'] }), { titles }), ['Critical finding']);
  assert.deepEqual(V.visitReasons(visit()), ['24 events on HTTP and SSH over 3.2 h']);
});

test('worth a look: visits that share a reason are one group, and groups differ', () => {
  const rules = (o, n, source = `198.51.100.${n}`) => visit({ id: String(n), source, ...o });
  const replay = { max_severity: 'critical', rule_ids: ['COR-008', 'HT-001'], classification_counts: { canary_invocation: 1 } };
  const list = [
    ...[1, 2, 3, 4, 5, 6].map((n) => rules({ ...replay, sensor_kinds: n === 6 ? ['http', 'mcp', 'correlation'] : ['http'] }, n)),
    rules(replay, 7, '198.51.100.1'), // the same visitor again
    rules({ max_severity: 'high', rule_ids: ['AGT-001'] }, 8), rules({ ...replay, rule_ids: ['COR-008', 'AGT-001'] }, 9),
    rules({ max_severity: 'high', rule_ids: ['CMD-003'] }, 10),
    rules({ actor: { assessment: 'likely_human' } }, 11),
    rules({ classification_counts: { canary_invocation: 1 } }, 12),
    rules({}, 13),
  ];
  const got = V.lookGroups(list, { titles: { 'CMD-003': { title: 'shell command in tool arguments', severity: 'high' } } });
  assert.deepEqual(got.map((g) => g.text), [
    '7 visitors used a planted credential on another decoy', // six and the one that also followed an instruction
    '2 visitors followed an instruction planted in a decoy',
    '1 visitor matched the rule “shell command in tool arguments”',
    '1 visitor left irregular pauses, which can mean a person',
    '8 visitors touched a canary',
  ]);
  assert.equal(got[0].visits.length, 3);
  assert.ok(got[0].visits.some((s) => s.id === '6'), 'a different shape is shown before more of the same');
  assert.equal(got[1].visits[0].id, '8', 'someone the group above did not count comes first');
  const shown = got.flatMap((g) => g.visits.map((s) => s.source));
  assert.equal(new Set(shown).size, shown.length, 'a visitor is shown once');
  // The same six visitors twice over are not two groups.
  assert.equal(V.lookGroups(list.slice(0, 6)).length, 1);
  assert.deepEqual(V.lookGroups([visit()]), []);
  assert.deepEqual(V.lookGroups(null), []);
  assert.doesNotMatch(got.map((g) => g.text).join(), /attack|incident|\bbot\b/i);
});

test('field note: how many of which severity found room, or only the total when not all are listed', () => {
  const t = [{ key: 'critical', drawn: 78, of: 78 }, { key: 'high', drawn: 91, of: 156 }, { key: 'other', drawn: 138, of: 214 }];
  assert.equal(V.tallyText(t, { total: 448 }), '307 of 448 visits drawn: all 78 critical, 91 of 156 high and 138 of 214 others.');
  assert.equal(V.tallyText([{ key: 'other', drawn: 3, of: 3 }], { total: 3 }), 'All 3 visits drawn.');
  assert.equal(V.tallyText([{ key: 'high', drawn: 200, of: 200 }], { total: 1325 }), '200 of 1,325 visits drawn, from the newest 200.');
});

test('the title compares only with a window the index still holds', () => {
  const ov = { ...OV, generated_at: '2026-12-21T22:00:00Z' };
  const at = (index) => V.fieldAnswer({ ...ov, index: { events: 9, ...index } }, '24h').title;
  assert.match(at({ history: 'complete', oldest: '2026-12-21T01:00:00Z' }), /the day before$/);
  assert.match(at({ history: 'truncated', oldest: '2026-12-19T21:00:00Z' }), /the day before$/);
  // Half of the day before was already dropped: now would look busier.
  assert.doesNotMatch(at({ history: 'truncated', oldest: '2026-12-20T06:00:00Z' }), /before/);
  assert.doesNotMatch(at({ history: 'truncated' }), /before/);
  const rows = V.whatChanged({ ov: { ...ov, index: { history: 'truncated', oldest: '2026-12-20T06:00:00Z' } }, window: '24h' });
  assert.ok(rows.length && rows.every((r) => !r.note));
});

test('what changed: from the digest and campaigns, else from the overview; zeros are left out', () => {
  const rows = V.whatChanged({ ov: OV, window: '24h', since: '2026-12-20T12:00:00Z', digest: { new_sources: 10, returning_sources: 8, honeytoken_hits: 1, agent_canary_hits: 0, new_techniques: [{}, {}] }, campaigns: { items: [{ first_seen: '2026-12-21T02:00:00Z' }, { first_seen: '2026-12-01T02:00:00Z' }] } });
  assert.deepEqual(rows.map((r) => `${r.n} ${r.text}`), ['1 planted credential came back', '1 campaign started', '10 sources not seen the day before', '2 techniques not seen the day before']);
  assert.equal(rows[2].note, '8 came back');
  const older = V.whatChanged({ ov: OV, window: '24h' });
  assert.deepEqual(older.map((r) => [r.n, r.text, r.note]), [[18, 'sources', '9 the day before'], [60, 'canary touches', '29 the day before'], [16, 'correlation signals', '']]);
  assert.deepEqual(V.whatChanged({ ov: {}, window: '1h' }), []);
});

test('story title: decoys touched, not the correlation engine; "at least" when the list was cut', () => {
  const t = (sensor, classification = 'interaction') => ({ sensor, classification });
  const d = { source: 'evil‮txt', event_count: 9, duration_ms: 8500, sensors: ['a', 'b', 'correlate'], sensor_kinds: ['correlation', 'http'], timeline: [t('a'), t('b'), t('correlate', 'correlation_signal')] };
  assert.equal(joined(V.storyAnswer(d).slice(1)), ' touched 2 decoys in 8.5 s');
  assert.equal(V.storyAnswer(d)[0].t, 'ev');
  assert.ok(bidiRuns(V.storyAnswer(d)[0].v).some((r) => r.control === 'RLO'), 'the source is passed on untouched for the evidence renderer');
  assert.match(joined(V.storyAnswer({ ...d, sensors_truncated: true }).slice(1)), /touched at least 2 decoys/);
  assert.match(joined(V.storyAnswer({ ...d, timeline_truncated: true }).slice(1)), / touched 2 decoys/, 'nor when only the list of sensors is left');
  assert.match(joined(V.storyAnswer({ source: 's', sensors: ['correlate', 'a'], sensor_kinds: ['http'], timeline: [] }).slice(1)), / touched 2 decoys/, 'a decoy may carry the name');
  assert.equal(joined(V.storyAnswer({ source: 's', event_count: 1, duration_ms: 0, sensors: [], timeline: [] }).slice(1)), ' left 1 event');
});

test('whatChanged: nothing is called new when the window before is no longer held in full', () => {
  const digest = { new_sources: 10, returning_sources: 8, new_techniques: ['T1110'], honeytoken_hits: 3 };
  const campaigns = { items: [{ first_seen: '2026-12-20T13:00:00Z' }] };
  const args = { window: '24h', since: '2026-12-20T12:00:00Z', digest, campaigns };
  const cut = { ...OV, index: { history: 'truncated', oldest: '2026-12-20T06:00:00Z' } };
  assert.equal(V.whatChanged({ ov: OV, ...args }).length, 4);
  assert.deepEqual(V.whatChanged({ ov: cut, ...args }).map((r) => [r.n, r.text]), [[3, 'planted credentials came back']]);
});
