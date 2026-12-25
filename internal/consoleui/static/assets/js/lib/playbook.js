// A campaign's route as geometry. The route is the steps its visits share, on
// the surfaces they used, one column per step; under it every visit is a row
// on the same columns, so a step someone skipped is a gap in that row. The
// same rows can stand on a time scale instead, which compares pace.
//
// Pure. Only what the response says is placed: a visit without step marks has
// no row, and a step the server did not count has no share.

import { SURFACES } from './track.js';
import { formatCount } from './format.js';
import { plural, listJoin } from './insight.js';

const arr = (v) => (Array.isArray(v) ? v : []);
const r1 = (n) => Math.round(n * 10) / 10;
const rank = (k) => (SURFACES.indexOf(k) < 0 ? SURFACES.length : SURFACES.indexOf(k));

// The surfaces a route touches, in the order every drawing uses.
export function routeKinds(steps) {
  return [...new Set(arr(steps).map((s) => s?.kind || ''))].sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1));
}

// The route: lanes, a stop per step, and the line through them. `total` is
// the campaign's session count, the denominator the server counts against.
// `drop` lowers the line in its lane, where the lane's name sits inside it.
export function routeLayout(steps, { total = 0, x0 = 0, width, laneHeight = 14, laneGap = 2, top = 0, drop = 0 } = {}) {
  const list = arr(steps);
  const kinds = routeKinds(list);
  const lanes = kinds.map((kind, i) => ({ kind, y: top + i * (laneHeight + laneGap), h: laneHeight }));
  const col = list.length ? width / list.length : width;
  const stops = list.map((s, i) => {
    const lane = kinds.indexOf(s?.kind || '');
    const n = Number(s?.sessions);
    const share = Number.isFinite(n) && s.sessions !== null && total > 0 ? Math.min(1, n / total) : null;
    return { i, x: r1(x0 + col * (i + 0.5)), y: r1(lanes[lane].y + laneHeight / 2 + drop), lane, share, all: share === 1 };
  });
  const points = [];
  stops.forEach((s, i) => {
    const p = stops[i - 1];
    if (p && p.y !== s.y) points.push([r1((p.x + s.x) / 2), p.y], [r1((p.x + s.x) / 2), s.y]);
    points.push([s.x, s.y]);
  });
  return { lanes, stops, points, col, height: lanes.length ? lanes.length * (laneHeight + laneGap) - laneGap : 0 };
}

const marksOf = (s, n) => arr(s?.step_marks).filter((m) => Number.isInteger(m?.index) && m.index >= 0 && m.index < n && Number.isFinite(Number(m?.offset_ms))).map((m) => ({ i: m.index, t: Math.max(0, Number(m.offset_ms)) })).sort((a, b) => a.i - b.i);

// Offsets on a log scale: a second and an hour both stay readable.
const LOG0 = 500;
const f = (t) => Math.log10(1 + t / LOG0);
const TICKS = [0, 1e3, 5e3, 30e3, 120e3, 600e3, 3600e3, 6 * 3600e3, 86400e3, 4 * 86400e3];
export function paceScale(sessions, n, { x0, width }) {
  const far = Math.max(1000, ...arr(sessions).flatMap((s) => marksOf(s, n).map((m) => m.t)));
  const x = (t) => r1(x0 + (f(t) / f(far)) * width);
  const ticks = [];
  for (const t of TICKS) if (t <= far && (!ticks.length || x(t) - x(ticks[ticks.length - 1]) > 52)) ticks.push(t);
  return { far, x, ticks: ticks.map((t) => ({ t, x: x(t) })) };
}

// One row per visit that has marks. `xOf(mark)` places a mark.
// `unsure`: the steps that visits may have taken after what was kept, so a
// row without one of those is not said to have skipped it.
export function compareRows(sessions, n, { xOf, top = 0, rowHeight = 26, unsure = new Set() } = {}) {
  const rows = [];
  for (const s of arr(sessions)) {
    const marks = marksOf(s, n);
    if (!marks.length) continue;
    const y = r1(top + rows.length * rowHeight + rowHeight / 2);
    const placed = marks.map((m) => ({ ...m, x: xOf(m), y }));
    const last = marks[marks.length - 1].i;
    const got = new Set(marks.map((m) => m.i));
    rows.push({
      session: s, y, marks: placed, from: Math.min(...placed.map((m) => m.x)), to: Math.max(...placed.map((m) => m.x)),
      skipped: Array.from({ length: n }, (_, i) => i).filter((i) => !got.has(i) && !unsure.has(i)),
      unknown: Array.from({ length: n }, (_, i) => i).filter((i) => !got.has(i) && unsure.has(i)), stopped: last, took: Math.max(...marks.map((m) => m.t)),
    });
  }
  return { rows, height: rows.length * rowHeight };
}

// Which way a route differs from visit to visit, in one sentence.
export function routeSpread(rows, n) {
  if (!rows.length) return '';
  const whole = rows.filter((r) => !r.skipped.length && !r.unknown?.length).length;
  const quick = Math.min(...rows.map((r) => r.took));
  const slow = Math.max(...rows.map((r) => r.took));
  return { whole, quick, slow, text: whole === rows.length ? `All ${formatCount(rows.length)} took every step` : `${formatCount(whole)} of ${formatCount(rows.length)} took all ${formatCount(n)} steps${rows.some((r) => r.unknown?.length) ? ' that were compared' : ''}` };
}

// "39 read as a possible AI agent, 10 as automated, 21 without a clear reading"
const WORDS = { possibly_ai_agent: 'as a possible AI agent', likely_automated: 'as automated', likely_human: 'as a person', inconclusive: 'without a clear reading' };
export function readingsText(counts) {
  const parts = Object.entries(WORDS).filter(([k]) => Number(counts?.[k]) > 0).map(([k, w]) => ({ n: Number(counts[k]), w }));
  if (!parts.length) return '';
  const [first, ...rest] = parts;
  if (!rest.length && first.w === WORDS.inconclusive) return 'No clear reading';
  return listJoin([`${formatCount(first.n)} ${first.w === WORDS.inconclusive ? '' : first.n === 1 ? 'reads ' : 'read '}${first.w}`, ...rest.map((p) => `${formatCount(p.n)} ${p.w}`)]);
}

// The list's title: the server's count of campaigns, never the listed ones,
// and how many of those listed began within the last day.
export function campaignsAnswer(res, now = Date.now()) {
  const items = arr(res?.items);
  const total = Number.isInteger(res?.total_campaigns) ? res.total_campaigns : items.length;
  if (!total) return { total, listed: 0, title: 'No campaigns yet' };
  // The visits that are read reach back a day or so, so by them every campaign
  // is young. The memory knows when a second address first took the steps.
  const fresh = items.filter((c) => c?.before_sample !== true && now - Date.parse(c?.memory?.shared_since || c?.first_seen) < 86400e3).length;
  const cut = total > items.length || res?.truncated === true;
  const when = fresh === 0 ? '' : fresh === total ? `, ${total === 1 ? '' : total === 2 ? 'both ' : 'all '}first seen in the last day` : `, ${cut ? 'at least ' : ''}${formatCount(fresh)} first seen in the last day`;
  return { total, listed: items.length, title: `${plural(total, 'campaign')}${when}` };
}
