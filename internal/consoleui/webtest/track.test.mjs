// The drawing's geometry and grammar (lib/track.js): what a stroke's weight,
// a line's texture and the mark mean, how visits are packed without overlap at five
// visits and at 1,300, and that nothing is placed the API did not say.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as T from '../static/assets/js/lib/track.js';

const H = 3600e3;
const NOW = Date.parse('2026-12-21T12:00:00Z');
const iso = (ms) => new Date(ms).toISOString();
let seq = 0;
const visit = (o = {}) => {
  const id = (++seq).toString(16).padStart(32, '0');
  const last = o.last ?? NOW - H;
  return {
    id, source: o.source ?? `192.0.2.${seq % 250}`, first_seen: iso(last - (o.dur ?? 0)), last_seen: iso(last), duration_ms: o.dur ?? 0,
    event_count: o.events ?? 3, sensors: o.sensors ?? ['web'], sensor_kinds: o.kinds ?? ['http'], max_severity: o.sev ?? '',
    classification_counts: o.classes ?? { interaction: 3 }, rule_ids: o.rules ?? [], automation: { assessment: 'inconclusive', evidence: [] }, ...o.extra,
  };
};
const LANES = T.SURFACES.map((k) => ({ key: k, kind: k, by: 'surface', events: 1, buckets: [] }));
const field = (sessions, o = {}) => T.fieldLayout({ sessions, lanes: LANES, start: NOW - 24 * H, end: NOW, width: 1200, laneHeight: 72, gutter: 120, ...o });

test('grammar: weight grows with severity, and only high and critical leave neutral ink', () => {
  const w = ['', 'info', 'low', 'medium', 'high', 'critical'].map(T.trackWeight);
  assert.deepEqual([...w].sort((a, b) => a - b), w);
  assert.ok(w[4] > w[3] && w[5] > w[4]);
  assert.equal(T.trackWeight('bogus'), w[0], 'an unknown severity is not emphasised');
  assert.deepEqual(['', 'low', 'medium', 'high', 'critical', 'x"><b>'].map(T.trackTone), ['quiet', 'quiet', 'medium', 'high', 'critical', 'quiet']);
});

test('grammar: texture is the reading, with a fallback for servers without actor profiles', () => {
  const of = (assessment) => T.trackTexture({ actor: { assessment } });
  assert.deepEqual(['likely_automated', 'possibly_ai_agent', 'likely_human', 'inconclusive'].map(of), ['auto', 'agent', 'person', 'plain']);
  assert.equal(T.trackTexture({ automation: { assessment: 'consistent_with_automation' } }), 'auto');
  assert.equal(T.trackTexture({ automation: { assessment: 'mixed' } }), 'plain');
  // An actor that stays open is not overruled by the older field.
  assert.equal(T.trackTexture({ actor: { assessment: 'inconclusive' }, automation: { assessment: 'consistent_with_automation' } }), 'plain');
  const dashes = ['auto', 'agent', 'person', 'plain'].map((t) => T.trackDash(t, 2));
  assert.equal(new Set(dashes.slice(0, 2)).size, 2);
  assert.deepEqual(dashes.slice(2), ['', ''], 'solid lines carry no dash');
});

test('grammar: the one mark of a visit is a canary; three step shapes, no colour needed', () => {
  assert.equal(T.trackHead({ classification_counts: { interaction: 9, correlation_signal: 1, canary_invocation: 1 } }), 'canary_invocation');
  assert.equal(T.trackHead({ classification_counts: { interaction: 9, correlation_signal: 1 } }), '', 'nearly every visit has a signal: it says nothing');
  assert.equal(T.trackHead({}), '');
  const corners = (d) => (d.match(/L/g) || []).length;
  assert.equal(corners(T.markPath('canary_invocation', 5, 5, 3)), 3);
  assert.equal(corners(T.markPath('correlation_signal', 5, 5, 3)), 2);
  assert.match(T.markPath('interaction', 5, 5, 3), /a3 3/);
  // A person's line wavers, the same way every time; the others are straight.
  const a = T.railPath(0, 100, 10, { texture: 'person', seed: T.seedOf('x') });
  assert.equal(a, T.railPath(0, 100, 10, { texture: 'person', seed: T.seedOf('x') }));
  assert.match(a, /Q/);
  assert.equal(T.railPath(0, 100, 10, { texture: 'auto' }), 'M0 10H100');
});

test('rank: severity first, then what only a decoy can show', () => {
  const plain = visit({ sev: 'critical' });
  const replay = visit({ sev: 'critical', rules: ['HT-001'] });
  const quiet = visit({});
  assert.deepEqual(T.rankVisits([quiet, plain, replay]), [replay, plain, quiet]);
  assert.deepEqual(T.rankVisits(null), []);
});

test('lanes: one per decoy while they fit, one per surface beyond that; the correlation engine is no decoy', () => {
  const by = [{ sensor_id: 'ssh', kind: 'ssh', events: 4, buckets: [] }, { sensor_id: 'web', kind: 'http', events: 9, buckets: [] }, { sensor_id: 'correlate', kind: 'correlation', events: 2000, buckets: [] }];
  assert.deepEqual(T.fieldLanes(by, []).map((l) => [l.key, l.by]), [['web', 'decoy'], ['ssh', 'decoy']]);
  const many = Array.from({ length: 12 }, (_, i) => ({ sensor_id: `web-${i}`, kind: i % 2 ? 'http' : 'tcp', events: 5, buckets: [{ start: iso(NOW), interaction: 2, canary_invocation: 1, correlation_signal: 0 }] }));
  const lanes = T.fieldLanes(many, []);
  assert.deepEqual(lanes.map((l) => [l.key, l.events, l.decoys]), [['http', 30, 6], ['tcp', 30, 6]]);
  assert.equal(lanes[0].buckets[0].interaction, 18, 'a surface lane sums its decoys');
  // A listed visit on a decoy the overview left out would have no lane.
  assert.equal(T.fieldLanes(by, [visit({ sensors: ['other'], kinds: ['mcp'] })])[0].by, 'surface');
  assert.deepEqual(T.fieldLanes([], []), []);
  // By surface, sessions name the engine among their kinds too.
  const signalled = visit({ sensors: ['correlate', 'web'], kinds: ['correlation', 'http'] });
  assert.deepEqual(T.fieldLanes(by, [signalled], { max: 0 }).map((l) => l.key), ['http', 'ssh']);
  assert.deepEqual(T.fieldLanes([], [signalled]).map((l) => l.key), ['http']);
  // A session that holds signals only touched no decoy and forces nothing.
  assert.equal(T.fieldLanes(by, [visit({ sensors: ['correlate'], kinds: ['correlation'] })])[0].by, 'decoy');
});

test('field: a listed visit is a stroke in the lanes it touched, with a tail as long as it lasted', () => {
  const s = visit({ last: NOW - 2 * H, dur: 3 * H, kinds: ['ssh', 'http'] });
  const L = field([s]);
  const t = L.tracks[0];
  assert.deepEqual(t.rails.map((r) => r.lane), [0, 2], 'only the surfaces the session list names');
  const px = (ms) => 120 + ((ms - (NOW - 24 * H)) / (24 * H)) * (1200 - 120 - 10);
  assert.ok(Math.abs(t.x1 - px(NOW - 5 * H)) < 0.1 && Math.abs(t.x2 - px(NOW - 2 * H)) < 0.1);
  assert.equal(t.long, true);
  assert.equal(L.height, L.top + 4 * 72 + 3 * 3);
  // Started before the window: cut at the edge and said so.
  assert.equal(field([visit({ last: NOW - 23 * H, dur: 5 * H })]).tracks[0].clipped, true);
  // No usable times, or no known surface: not drawn, and counted.
  const bad = field([visit({ kinds: ['dns'] }), { ...visit(), first_seen: 'nope' }]);
  assert.equal(bad.tracks.length, 0);
  assert.equal(bad.skipped, 2);
});

// What a track covers in a lane: its stroke, and its tail when it has one.
const shapes = (t, L) => t.rails.flatMap((r) => {
  const [w] = T.strokeOf(t.tone, L.scale);
  const stroke = { lane: r.lane, x1: t.x1 - w / 2, x2: t.x1 + w / 2, y1: r.y - r.h / 2, y2: r.y + r.h / 2 };
  return t.long ? [stroke, { lane: r.lane, x1: t.x1, x2: t.x2, y1: r.y - t.weight / 2, y2: r.y + t.weight / 2 }] : [stroke];
});
function assertNoOverlap(L) {
  const all = L.tracks.flatMap((t, i) => shapes(t, L).map((s) => ({ ...s, i })));
  for (const s of all) assert.ok(s.y1 >= L.lanes[s.lane].y && s.y2 <= L.lanes[s.lane].y + L.lanes[s.lane].h, 'inside its lane');
  const e = 0.15; // coordinates are rounded to a tenth
  for (const a of all) for (const b of all) {
    if (a.i >= b.i || a.lane !== b.lane) continue;
    assert.ok(a.x2 <= b.x1 + e || b.x2 <= a.x1 + e || a.y2 <= b.y1 + e || b.y2 <= a.y1 + e, `visits ${a.i} and ${b.i} overlap`);
  }
}

test('field: visits that last seconds are strokes at their own time, severity in the size', () => {
  // The shape of a real seeded day: a median of half a minute.
  const day = Array.from({ length: 448 }, (_, i) => visit({
    last: NOW - ((i * 7919) % 86000) * 1e3, dur: [0, 6e3, 24e3, 71e3][i % 4], kinds: T.SURFACES.filter((_, k) => k === i % 4 || (i >> k) % 3 === 0),
    sev: i % 6 === 0 ? 'critical' : i % 3 === 0 ? 'high' : 'low', classes: { interaction: 3, correlation_signal: 2, ...(i % 6 === 0 ? { canary_invocation: 1 } : {}) },
  }));
  const L = field(day, { width: 1392, laneHeight: 100, labels: 9, labelWidth: () => 110 });
  assertNoOverlap(L);
  assert.ok(L.tracks.every((t) => !t.long));
  const tally = Object.fromEntries(T.fieldTally(L, day).map((g) => [g.key, g]));
  assert.deepEqual([tally.critical.drawn, tally.high.drawn], [tally.critical.of, tally.high.of], 'no severe visit is lost at the usual width');
  assert.ok(L.tracks.length > 430, `${L.tracks.length} drawn`);
  const area = (sev) => T.strokeOf(T.trackTone(sev)).reduce((a, b) => a * b);
  assert.ok(area('critical') > 1.8 * area('high') && area('high') > 1.5 * area('medium') && area('medium') > area('low'));
  // Never moved in time to make room.
  for (const t of L.tracks) assert.ok(Math.abs(t.x1 - L.x((Date.parse(t.session.first_seen) + Date.parse(t.session.last_seen)) / 2)) <= 0.051);
  // The mark is placed once per visit, above the lanes, and only for a canary.
  for (const t of L.tracks) assert.equal(Boolean(t.mark), t.tone === 'critical');
  assert.ok(L.tracks.filter((t) => t.mark).every((t) => t.mark.y < L.top));
  // Names say where to start: severe visits only, and clear of one another.
  const named = L.tracks.filter((t) => t.label);
  assert.ok(named.length >= 4 && named.every((t) => t.tone !== 'quiet'));
  const at = named.map((t) => [t.label.x, t.label.x + t.label.w]).sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < at.length; i++) assert.ok(at[i][0] >= at[i - 1][1]);
});

test('field: legible with five visits over a week, and with 1,300 in two hours', () => {
  const five = Array.from({ length: 5 }, (_, i) => visit({ last: NOW - i * 30 * H, dur: 60e3 }));
  const wide = T.fieldLayout({ sessions: five, lanes: LANES, start: NOW - 168 * H, end: NOW, width: 1200, laneHeight: 72, gutter: 120, labels: 12, labelWidth: () => 100, nameRows: 2, nameQuiet: true });
  assert.equal(wide.tracks.length, 5);
  assert.ok(wide.tracks.every((t) => !t.long && t.label), 'too short for a tail: a stroke, with its name');
  const many = Array.from({ length: 1300 }, (_, i) => visit({ last: NOW - ((i * 7919) % 7200) * 1e3, dur: ((i * 104729) % 5400) * 1e3, kinds: T.SURFACES.filter((_, k) => (i >> k) & 1 || k === i % 4), sev: ['', 'low', 'high', 'critical'][i % 4] }));
  const r = T.fieldRange(many, NOW - 24 * H, NOW);
  assert.equal(r.zoomed, true);
  assert.ok(r.start < Math.min(...many.map((s) => Date.parse(s.first_seen))), 'the lanes open on everything that is known');
  const L = T.fieldLayout({ sessions: many, lanes: LANES, start: r.start, end: r.end, width: 1200, laneHeight: 100, gutter: 120, labels: 9, labelWidth: () => 100 });
  assertNoOverlap(L);
  assert.ok(L.tracks.length >= 20, `${L.tracks.length} drawn`);
  assert.equal(L.tracks.length + L.skipped + L.outside, 1300, 'every visit is drawn or counted');
  assert.equal(T.fieldTally(L, many).reduce((n, g) => n + g.of - g.drawn, 0), L.skipped, 'and the tally says of which severity');
  assert.ok(L.tracks.filter((t) => t.tone === 'critical').length > L.tracks.filter((t) => t.tone === 'quiet').length, 'the most telling are drawn first');
  const names = L.tracks.filter((t) => t.label).map((t) => t.session.source);
  assert.equal(new Set(names).size, names.length, 'a source is named once');
});

test('field: the first page does not narrow the lanes when more pages will fill the window', () => {
  // 200 of 448 visits reach back ten hours; all of them, the whole day.
  const page = Array.from({ length: 200 }, (_, i) => visit({ last: NOW - i * 180e3 }));
  assert.equal(T.fieldRange(page, NOW - 24 * H, NOW).zoomed, true);
  assert.equal(T.fieldRange(page, NOW - 24 * H, NOW, { coming: 448 }).zoomed, false);
  const week = T.fieldRange(page, NOW - 168 * H, NOW, { coming: 448 });
  assert.equal(week.zoomed, true);
  assert.ok(week.start <= NOW - 22 * H, 'narrow, but with room for what is still to come');
  // Visits come from the newest events only: counting those back says how far
  // they can reach, however many visits are still to come.
  const hours = Array.from({ length: 24 }, (_, i) => ({ start: iso(NOW - (24 - i) * H), interaction: 900, canary_invocation: 0, correlation_signal: 0 }));
  const floor = T.scanFloor(hours, 8192, NOW - 24 * H);
  assert.equal(floor, NOW - 10 * H);
  assert.ok(T.fieldRange(page.slice(0, 60), NOW - 24 * H, NOW, { coming: 600, floor }).start > NOW - 12 * H);
  assert.equal(T.scanFloor(hours, 0, NOW - 24 * H), NOW - 24 * H, 'every event was read');
});

test('ripples: exact counts as a band around the middle of each lane, on one scale', () => {
  const b = (n) => [{ start: iso(NOW - 2 * H), interaction: n, canary_invocation: 0, correlation_signal: 0 }, { start: iso(NOW - H), interaction: 0, canary_invocation: 0, correlation_signal: 0 }];
  const L = T.fieldLayout({ sessions: [], lanes: [{ key: 'a', kind: 'http', by: 'decoy', buckets: b(400) }, { key: 'b', kind: 'tcp', by: 'decoy', buckets: b(4) }], start: NOW - 2 * H, end: NOW, width: 1000, laneHeight: 100 });
  const [a, c] = T.laneRipples(L.lanes, { start: NOW - 2 * H, end: NOW, x: L.x, size: H });
  assert.deepEqual([a.length, a[0].n, c[0].n], [1, 400, 4], 'an empty bucket draws nothing');
  assert.ok(Math.abs(a[0].h / c[0].h - 10) < 0.2, 'square root of the count, comparable between lanes');
  assert.ok(Math.abs(a[0].y + a[0].h / 2 - L.lanes[0].mid) < 0.1);
});

test('field: visits that arrive later take free rows and move nothing', () => {
  const L = field(Array.from({ length: 6 }, (_, i) => visit({ last: NOW - i * H, dur: 2 * H })));
  const before = JSON.stringify(L.tracks.map((t) => [t.x1, t.x2, t.rails]));
  const added = L.add(Array.from({ length: 30 }, (_, i) => visit({ last: NOW - i * 0.7 * H, dur: H, sev: 'critical' })));
  assert.ok(added.length > 0);
  assert.equal(JSON.stringify(L.tracks.slice(0, 6).map((t) => [t.x1, t.x2, t.rails])), before);
  assertNoOverlap(L);
});

test('range: the whole window unless the known visits sit in a corner of it', () => {
  const w = [NOW - 24 * H, NOW];
  assert.equal(T.fieldRange([visit({ last: NOW - 20 * H })], ...w).zoomed, false);
  assert.equal(T.fieldRange([visit({ last: NOW - 2 * H })], ...w).zoomed, true);
  assert.deepEqual(T.fieldRange([], ...w), { start: w[0], end: w[1], zoomed: false });
  assert.equal(T.fieldRange([visit({ last: NOW, dur: 0 })], ...w).zoomed, false, 'one visit now is not a range');
});

test('keyboard order is time order', () => {
  const L = field([visit({ last: NOW - H }), visit({ last: NOW - 9 * H }), visit({ last: NOW - 4 * H })]);
  const order = T.trackOrder(L.tracks).map((i) => L.tracks[i].x2);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
});

test('volume: exact stacked counts; a rare class stays visible', () => {
  const buckets = [{ start: iso(NOW - 2 * H), interaction: 1000, canary_invocation: 1, correlation_signal: 0 }, { start: iso(NOW - H), interaction: 0, canary_invocation: 0, correlation_signal: 0 }];
  const V = T.volumeLayout(buckets, { start: NOW - 2 * H, end: NOW, width: 210, height: 50 });
  assert.deepEqual(V.bars.map((b) => b.total), [1001, 0]);
  assert.deepEqual(V.bars[0].segments.map((s) => [s.key, s.n]), [['interaction', 1000], ['canary_invocation', 1]]);
  assert.ok(V.bars[0].segments[1].h >= 1.5);
  assert.equal(V.bars[1].segments.length, 0);
  assert.equal(V.bars[0].end, V.bars[1].start);
});

test('ticks: round times, at most what fits, aligned to the reader’s zone', () => {
  const t = T.timeTicks(NOW - 24 * H, NOW, 8);
  assert.ok(t.length >= 4 && t.length <= 9);
  assert.ok(t.every((x) => new Date(x.t).getUTCMinutes() === 0));
  const off = T.timeTicks(NOW - 24 * H, NOW, 8, 5.5 * H);
  assert.ok(off.every((x) => new Date(x.t + 5.5 * H).getUTCMinutes() === 0));
  assert.deepEqual(T.timeTicks(5, 5), []);
});

test('session: every step at its order, bursts and pauses both readable, signals off the track', () => {
  const ev = (i, sensor, gap, cls = 'interaction') => ({ event_id: String(i).padStart(32, '0'), time: iso(NOW + i * 1000), gap_ms: gap, sensor, kind: sensor === 'correlate' ? 'correlation' : 'http', classification: cls, rule_ids: [], summary: 's' });
  const timeline = [ev(0, 'a', null), ev(1, 'a', 200), ev(2, 'b', 0), ev(3, 'correlate', 10, 'correlation_signal'), ev(4, 'a', 20 * 60e3), ev(5, 'a', 700)];
  const L = T.sessionLayout({ timeline, phases: [{ stage: 'discovery', event_ids: timeline.slice(0, 3).map((e) => e.event_id) }, { stage: 'decoy_credential_replay', event_ids: timeline.slice(3).map((e) => e.event_id) }] }, { width: 900, gutter: 120 });
  assert.equal(L.steps.length, 6);
  assert.deepEqual(L.lanes.map((l) => [l.key, l.steps]), [['a', 4], ['b', 1]], 'the correlation engine is not a lane');
  for (let i = 1; i < 6; i++) assert.ok(L.steps[i].x > L.steps[i - 1].x, 'time never goes back, even at a zero gap');
  assert.ok(L.steps[5].x <= 900 && L.steps[0].x >= 120);
  assert.equal(L.breaks.length, 1);
  assert.equal(L.breaks[0].ms, 20 * 60e3);
  assert.equal(L.steps[3].lane, -1);
  assert.ok(L.steps[3].y < L.lanes[0].y, 'a signal sits above the decoys');
  assert.ok(L.segments.some((s) => s.quiet), 'the pause is not drawn as activity');
  assert.ok(!L.segments.some((s) => s.points.some(([, y]) => y === L.steps[3].y)), 'the track never passes through a signal');
  assert.deepEqual(L.stages.map((s) => s.stage), ['discovery', 'decoy_credential_replay']);
  assert.equal(L.stages[0].x2, L.stages[1].x1, 'stages meet');
  // A slow visitor's own pace is not a pause.
  const slow = { cadence: { median_gap_ms: 7 * 60e3 }, timeline: [ev(0, 'a', null), ev(1, 'a', 7 * 60e3), ev(2, 'a', 8 * 60e3)] };
  assert.equal(T.sessionLayout(slow, { width: 900 }).breaks.length, 0);
  assert.equal(T.pauseMs(slow), 28 * 60e3);
  assert.equal(T.sessionLayout({ timeline: [] }, { width: 900 }).steps.length, 0);
});

test('session: 200 steps stay inside the drawing and in order', () => {
  const timeline = Array.from({ length: 200 }, (_, i) => ({ event_id: String(i), time: iso(NOW + i), gap_ms: i ? (i % 17 === 0 ? 9 * 60e3 : i % 5) : null, sensor: `d${i % 6}`, kind: 'tcp', classification: 'interaction', rule_ids: [] }));
  const L = T.sessionLayout({ timeline }, { width: 700, gutter: 100 });
  assert.ok(L.steps.every((s) => s.x >= 100 && s.x <= 700), `${L.steps.at(-1).x}`);
  for (let i = 1; i < 200; i++) assert.ok(L.steps[i].x >= L.steps[i - 1].x);
  assert.ok(L.r >= 2.5, 'marks never vanish');
});

test('campaign: rows start together, the same step is joined, missing steps are not invented', () => {
  const s = (marks) => ({ ...visit(), step_marks: marks.map(([index, offset_ms]) => ({ index, offset_ms })) });
  const L = T.campaignLayout({ steps: [{}, {}, {}], sessions: [s([[0, 0], [1, 1000], [2, 5000]]), s([[0, 0], [2, 60000]]), s([[0, 0], [1, 900]])] }, { width: 800, gutter: 100 });
  assert.equal(new Set(L.rows.map((r) => r.marks[0].x)).size, 1, 'aligned to the first step');
  assert.deepEqual(L.rows.map((r) => r.missing), [[], [1], [2]]);
  assert.ok(L.rows[1].marks[1].x > L.rows[0].marks[2].x, 'a slower visit leans right');
  assert.deepEqual(L.strands.map((k) => k.index).sort(), [0, 0, 2], 'no strand crosses a row that skipped the step');
  assert.ok(L.rows.every((r) => r.marks.every((m) => m.x <= 800)));
});

test('glyph: four lanes in a fixed order, full width, the canary on no lane in particular', () => {
  const g = T.glyphLayout(visit({ kinds: ['correlation', 'tcp', 'http'], dur: 30 * 60e3, sev: 'critical', classes: { canary_invocation: 1 } }));
  assert.deepEqual(g.lanes.map((l) => [l.kind, l.on]), [['http', true], ['mcp', false], ['ssh', false], ['tcp', true]]);
  assert.equal(g.ys.length, 2);
  assert.ok(g.mark.y > g.ys[0] && g.mark.y < g.ys[1]);
  const plain = [0, 60e3, 100 * H].map((dur) => T.glyphLayout(visit({ dur })));
  assert.equal(new Set(plain.map((p) => p.x2)).size, 1, 'length is in the words, not here');
  assert.ok(plain[0].x2 - plain[0].x1 > 66 && plain[0].x2 <= 72);
  assert.equal(plain[0].mark, null);
  assert.deepEqual(T.glyphLayout(null).ys, []);
});
