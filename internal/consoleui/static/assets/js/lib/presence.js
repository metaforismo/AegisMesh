// One source over time. Its visits never overlap (a visit ends where the
// source went quiet), so a single line per decoy is enough: the field, seen
// from the visitor's side. Pure.

import { decoysOf } from './taxonomy.js';
import { SURFACES, trackHead, trackTexture, trackTone, trackWeight } from './track.js';

const arr = (v) => (Array.isArray(v) ? v : []);
const ms = (v) => { const n = Date.parse(v); return Number.isFinite(n) ? n : NaN; };
const r1 = (n) => Math.round(n * 10) / 10;

// Surfaces and decoys without the correlation engine, which the server lists
// among them when a rule linked something.
export const realKinds = (kinds) => SURFACES.filter((k) => arr(kinds).includes(k));
// `s` is a session or a source summary (which calls its kinds `kinds`).
export const realSensors = (s) => decoysOf({ sensors: arr(s?.sensors).filter((id) => typeof id === 'string' && id), sensor_kinds: s?.sensor_kinds || s?.kinds });

// Visits as shares of a window (0 to 1), for a strip in a table row.
export function stripVisits(visits, start, end) {
  const span = end - start;
  if (!(span > 0)) return [];
  const at = (t) => Math.max(0, Math.min(1, (t - start) / span));
  return arr(visits).map((s) => ({ s, a: ms(s?.first_seen), b: ms(s?.last_seen) }))
    .filter((v) => Number.isFinite(v.a) && Number.isFinite(v.b) && v.b >= start && v.a <= end)
    .map(({ s, a, b }) => ({ session: s, x1: at(a), x2: at(b), tone: trackTone(s.max_severity), texture: trackTexture(s), weight: Math.min(2.5, trackWeight(s.max_severity)), mark: trackHead(s) }))
    .sort((p, q) => p.x1 - q.x1);
}

// The large drawing: a lane per decoy while they can be read, else one per
// surface; each visit crosses the lanes it touched.
export function visitsLayout(visits, { start, end, width, gutter = 0, laneHeight = 34, laneGap = 3, maxLanes = 8, pad = 12 } = {}) {
  const list = arr(visits).filter((s) => Number.isFinite(ms(s?.first_seen)) && Number.isFinite(ms(s?.last_seen)));
  const ids = [...new Set(list.flatMap((s) => realSensors(s)))];
  const by = ids.length && ids.length <= maxLanes && list.every((s) => realSensors(s).length && !s.sensors_truncated) ? 'decoy' : 'surface';
  const keysOf = (s) => (by === 'decoy' ? realSensors(s) : realKinds(s.sensor_kinds));
  const keys = [...new Set(list.flatMap(keysOf))];
  if (by === 'surface') keys.sort((a, b) => SURFACES.indexOf(a) - SURFACES.indexOf(b));
  else keys.sort((a, b) => list.filter((s) => keysOf(s).includes(b)).length - list.filter((s) => keysOf(s).includes(a)).length || (a < b ? -1 : 1));
  const lanes = keys.map((key, i) => ({ key, by, y: i * (laneHeight + laneGap), h: laneHeight, visits: list.filter((s) => keysOf(s).includes(key)).length }));
  const plot = { x: gutter + pad, w: Math.max(1, width - gutter - pad * 2) };
  const x = (t) => r1(plot.x + (Math.max(start, Math.min(end, t)) - start) / Math.max(1, end - start) * plot.w);
  const tracks = list.map((s) => {
    const ys = lanes.filter((l) => keysOf(s).includes(l.key)).map((l) => r1(l.y + l.h / 2));
    return { session: s, x1: x(ms(s.first_seen)), x2: x(ms(s.last_seen)), ys, tone: trackTone(s.max_severity), texture: trackTexture(s), weight: trackWeight(s.max_severity), mark: trackHead(s) };
  }).filter((t) => t.ys.length).sort((a, b) => a.x1 - b.x1);
  return { lanes, tracks, plot, x, height: lanes.length ? lanes.length * (laneHeight + laneGap) - laneGap : 0 };
}

// "5 of 12 visits read as automated or as a possible AI agent."
export function readingTally(visits) {
  const out = { auto: 0, agent: 0, person: 0, plain: 0, total: arr(visits).length };
  for (const s of arr(visits)) out[trackTexture(s)]++;
  return out;
}
