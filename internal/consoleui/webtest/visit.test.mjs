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
  const look = V.worthALook([visit({ id: '1' }), visit({ id: '2', max_severity: 'high' }), visit({ id: '3', source: 'x', max_severity: 'critical' })]);
  assert.deepEqual(look.map((l) => [l.session.id, l.more]), [['3', 0], ['2', 1]], 'one row per source');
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
  const d = { source: 'evil‮txt', event_count: 9, duration_ms: 8500, sensors: ['correlator', 'a', 'b'], timeline: [t('a'), t('b'), t('correlator', 'correlation_signal')] };
  assert.equal(joined(V.storyAnswer(d).slice(1)), ' touched 2 decoys in 8.5 s');
  assert.equal(V.storyAnswer(d)[0].t, 'ev');
  assert.ok(bidiRuns(V.storyAnswer(d)[0].v).some((r) => r.control === 'RLO'), 'the source is passed on untouched for the evidence renderer');
  assert.match(joined(V.storyAnswer({ ...d, sensors_truncated: true }).slice(1)), /touched at least 2 decoys/);
  assert.equal(joined(V.storyAnswer({ source: 's', event_count: 1, duration_ms: 0, sensors: [], timeline: [] }).slice(1)), ' left 1 event');
});
