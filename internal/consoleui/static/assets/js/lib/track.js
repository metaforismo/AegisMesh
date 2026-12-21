// The product's one drawing, as geometry: a visit is a TRACK across the
// decoys it touched. Four scales share this grammar: the field (every recent
// visit), a campaign (visits aligned to their first step), a session (one
// track, step by step) and the glyph (a track small enough for a table row).
//
// Vertical position is the decoy or surface; horizontal is time. Severity
// sets the weight of the line, the automation reading sets its texture, and
// the mark at the end has the shape of the most telling thing the visit did.
//
// Pure: numbers in, numbers out. The rule every function keeps is that
// nothing is drawn that the API did not say. A session list gives surfaces,
// first and last seen, severity and a reading, but not the steps, so a
// listed visit is a span over its lanes with no marks inside it.

import { severityRank } from './taxonomy.js';

// Lanes keep one order everywhere, so a shape means the same thing on every
// screen.
export const SURFACES = Object.freeze(['http', 'mcp', 'ssh', 'tcp']);

const r1 = (n) => Math.round(n * 10) / 10;
const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
const ms = (v) => {
  const n = typeof v === 'number' ? v : Date.parse(v);
  return Number.isFinite(n) ? n : NaN;
};
const arr = (v) => (Array.isArray(v) ? v : []);

// ---- Grammar -------------------------------------------------------------------

// Line weight by highest severity. The word is always available beside the
// drawing; weight is the first cue and colour only the second.
const WEIGHTS = [1.25, 1.25, 1.5, 2, 2.75, 3.5]; // none, info … critical
export const trackWeight = (severity) => WEIGHTS[severityRank(severity) + 1] ?? WEIGHTS[0];

// The tone class of a line: only high and critical leave the neutral ink.
export function trackTone(severity) {
  return severity === 'critical' || severity === 'high' ? severity : severity === 'medium' ? 'medium' : 'quiet';
}

// Line texture by automation reading: a reading, never a verdict. Servers
// without actor profiles only say "consistent with automation".
export function trackTexture(s) {
  switch (s?.actor?.assessment) {
    case 'likely_automated': return 'auto';
    case 'possibly_ai_agent': return 'agent';
    case 'likely_human': return 'person';
    case 'inconclusive': return 'plain';
    default: return s?.automation?.assessment === 'consistent_with_automation' ? 'auto' : 'plain';
  }
}

// Dash pattern for a texture at a line weight (butt caps, SVG units).
export function trackDash(texture, weight = 1.5) {
  const w = Math.max(1, weight);
  if (texture === 'auto') return `${r1(w + 3)} ${r1(w + 1)}`;
  if (texture === 'agent') return `${r1(w * 2 + 5)} ${r1(w + 1)} ${r1(w * 0.75 + 0.5)} ${r1(w + 1)}`;
  return '';
}

// The mark a listed visit ends with: the most telling class it contains.
// It says "this visit included one", not "it happened here".
export function trackHead(s) {
  const c = s?.classification_counts || {};
  if (Number(c.canary_invocation) > 0) return 'canary_invocation';
  if (Number(c.correlation_signal) > 0) return 'correlation_signal';
  return 'interaction';
}

// The shape of a mark centred on (x, y) with radius r, as path data. The
// same three shapes as the .glyph component: circle, diamond, triangle.
export function markPath(cls, x, y, r) {
  if (cls === 'canary_invocation') return `M${r1(x)} ${r1(y - r * 1.25)}L${r1(x + r * 1.25)} ${r1(y)}L${r1(x)} ${r1(y + r * 1.25)}L${r1(x - r * 1.25)} ${r1(y)}z`;
  if (cls === 'correlation_signal') return `M${r1(x)} ${r1(y - r * 1.2)}L${r1(x + r * 1.2)} ${r1(y + r)}L${r1(x - r * 1.2)} ${r1(y + r)}z`;
  return `M${r1(x - r)} ${r1(y)}a${r1(r)} ${r1(r)} 0 1 0 ${r1(2 * r)} 0a${r1(r)} ${r1(r)} 0 1 0 ${r1(-2 * r)} 0z`;
}

// A stable small number from an id, so a hand-drawn line keeps its hand.
export function seedOf(id) {
  let h = 7;
  for (const ch of String(id ?? '')) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return h;
}

// A horizontal run from x1 to x2. A "person" line wavers; every other
// texture is straight.
export function railPath(x1, x2, y, { texture = 'plain', seed = 0, amp = 1.4 } = {}) {
  if (texture !== 'person' || x2 - x1 < 10) return `M${r1(x1)} ${r1(y)}H${r1(x2)}`;
  const n = Math.max(2, Math.round((x2 - x1) / 11));
  const step = (x2 - x1) / n;
  let d = `M${r1(x1)} ${r1(y)}`;
  for (let i = 1; i <= n; i++) {
    const wob = ((((seed >>> (i % 13)) & 7) / 7) - 0.5) * 2 * amp;
    const cy = y + (i % 2 ? -1 : 1) * (amp * 0.8) + wob * 0.6;
    d += `Q${r1(x1 + step * (i - 0.5))} ${r1(cy)} ${r1(x1 + step * i)} ${r1(i === n ? y : y + wob * 0.35)}`;
  }
  return d;
}

// ---- Which visits matter first ----------------------------------------------------

const has = (s, id) => arr(s?.rule_ids).includes(id);

// Order for drawing and for "worth a look": the severity word first, then
// what only a decoy can show (a planted credential coming back, a planted
// instruction followed, a canary touched), then the reading. Not a score:
// it is never shown.
export function visitRank(s) {
  const c = s?.classification_counts || {};
  return (severityRank(s?.max_severity) + 1) * 10
    + (has(s, 'HT-001') || has(s, 'COR-008') ? 14 : 0)
    + (has(s, 'AGT-001') ? 9 : 0)
    + (Number(c.canary_invocation) > 0 ? 6 : 0)
    + (Number(c.correlation_signal) > 0 ? 3 : 0)
    + (s?.campaign_id ? 3 : 0)
    + (trackTexture(s) === 'agent' ? 5 : trackTexture(s) === 'auto' ? 2 : 0)
    + Math.min(4, Math.log2(1 + (Number(s?.event_count) || 0)) / 2);
}

export function rankVisits(list) {
  return arr(list)
    .map((s) => ({ s, k: visitRank(s), t: ms(s?.last_seen) }))
    .sort((a, b) => b.k - a.k || (b.t || 0) - (a.t || 0))
    .map((x) => x.s);
}

// ---- Lanes ----------------------------------------------------------------------

const surfaceOrder = (k) => {
  const i = SURFACES.indexOf(k);
  return i < 0 ? SURFACES.length : i;
};

// One lane per decoy while they can all be read, otherwise one per surface.
// `bySensor` is the overview's by_sensor (exact counts for the window);
// entries without a kind (the correlation engine) are not decoys.
export function fieldLanes(bySensor, sessions, { max = 8 } = {}) {
  const sensors = arr(bySensor).filter((s) => s && typeof s.sensor_id === 'string' && s.kind);
  const seen = new Set(sensors.map((s) => s.sensor_id));
  const perDecoy = sensors.length > 0 && sensors.length <= max;
  if (perDecoy) {
    const lanes = sensors
      .map((s) => ({ key: s.sensor_id, kind: s.kind, by: 'decoy', events: Number(s.events) || 0, buckets: arr(s.buckets) }))
      .sort((a, b) => surfaceOrder(a.kind) - surfaceOrder(b.kind) || b.events - a.events || (a.key < b.key ? -1 : 1));
    // Every listed visit must land somewhere: a decoy the overview did not
    // list sends the field back to surfaces.
    if (arr(sessions).every((v) => arr(v?.sensors).some((id) => seen.has(id)))) return lanes;
  }
  const kinds = new Set([...sensors.map((s) => s.kind), ...arr(sessions).flatMap((v) => arr(v?.sensor_kinds))].filter(Boolean));
  return [...kinds].sort((a, b) => surfaceOrder(a) - surfaceOrder(b) || (a < b ? -1 : 1)).map((kind) => {
    const mine = sensors.filter((s) => s.kind === kind);
    return { key: kind, kind, by: 'surface', events: mine.reduce((n, s) => n + (Number(s.events) || 0), 0), decoys: mine.length, buckets: sumBuckets(mine) };
  });
}

const total = (b) => (Number(b?.interaction) || 0) + (Number(b?.canary_invocation) || 0) + (Number(b?.correlation_signal) || 0);

function sumBuckets(rows) {
  const lists = rows.map((r) => arr(r.buckets)).filter((b) => b.length);
  if (!lists.length) return [];
  return lists[0].map((b, i) => ({ start: b.start, interaction: lists.reduce((n, l) => n + total(l[i]), 0) }));
}

const laneIndexes = (s, lanes) => {
  const keys = new Set(lanes[0]?.by === 'decoy' ? arr(s?.sensors) : arr(s?.sensor_kinds));
  return lanes.map((l, i) => (keys.has(l.key) ? i : -1)).filter((i) => i >= 0);
};

// ---- The field -------------------------------------------------------------------

// Part of the window the lanes show. Sessions are rebuilt from the newest
// events only, so on a busy console every known visit can sit in the last
// hour or two of the day; drawing them against the whole day would crush
// them into a corner. Then the lanes open on the known part and the volume
// strip under them keeps the whole window.
export function fieldRange(sessions, start, end, { min = 0.5 } = {}) {
  const firsts = arr(sessions).map((s) => ms(s?.first_seen)).filter(Number.isFinite);
  if (!firsts.length || !(end > start)) return { start, end, zoomed: false };
  const from = Math.max(start, Math.min(...firsts));
  if (end - from >= (end - start) * min || end - from < 60e3) return { start, end, zoomed: false };
  const pad = (end - from) * 0.04;
  return { start: Math.max(start, from - pad), end, zoomed: true };
}

// Pack visits into the lanes. Most telling first; a visit that finds no free
// row in every lane it needs is left out and counted, never overdrawn, so
// the field stays legible with five visits and with thousands.
export function fieldLayout({
  sessions, lanes, start, end, width, laneHeight = 72, laneGap = 3, gutter = 0, padRight = 10, top = 0,
  rowHeight = 7, foot = 12, maxTracks = 120, labels = 0, labelWidth = () => 0,
}) {
  const plot = { x: gutter, w: Math.max(1, width - gutter - padRight) };
  const span = Math.max(1, end - start);
  const x = (t) => plot.x + clamp((t - start) / span, 0, 1) * plot.w;
  const rows = Math.max(1, Math.floor((laneHeight - foot - 6) / rowHeight));
  const rowOrder = Array.from({ length: rows }, (_, i) => i)
    .sort((a, b) => Math.abs(a - (rows - 1) / 2) - Math.abs(b - (rows - 1) / 2) || a - b);
  const laneY = (i) => top + i * (laneHeight + laneGap);
  const used = arr(lanes).map(() => Array.from({ length: rows }, () => []));
  const free = (li, row, a, b) => row >= 0 && row < rows && used[li][row].every(([p, q]) => b <= p || a >= q);
  const lead = (laneHeight - foot - rows * rowHeight) / 2;
  const rowY = (li, row) => r1(laneY(li) + lead + (row + 0.5) * rowHeight);

  const out = {
    lanes: arr(lanes).map((l, i) => ({ ...l, y: laneY(i), h: laneHeight })),
    height: top + arr(lanes).length * (laneHeight + laneGap) - (arr(lanes).length ? laneGap : 0),
    plot, tracks: [], considered: 0, skipped: 0, outside: 0, x,
  };
  // One label per source: naming the same visitor twice says nothing new.
  const labelled = new Set();

  out.add = (list) => {
    const added = [];
    for (const s of rankVisits(list)) {
      const a = ms(s?.first_seen);
      const b = ms(s?.last_seen);
      const at = laneIndexes(s, out.lanes);
      if (!Number.isFinite(a) || !Number.isFinite(b) || !at.length) { out.skipped++; continue; }
      out.considered++;
      if (b < start || a > end) { out.outside++; continue; }
      if (out.tracks.length >= maxTracks) { out.skipped++; continue; }
      const weight = trackWeight(s.max_severity);
      const head = weight >= 2.75 ? 4 : 3.25;
      const x1 = x(a);
      const x2 = Math.max(x1, x(b));
      const from = x1 - 4;
      const to = x2 + head + 4;
      // A named visit takes a row where its name fits beside it; when no row
      // has the room it is drawn without one.
      const w = labelled.size < labels && !labelled.has(s.source) ? labelWidth(s) : 0;
      const top0 = at[0];
      const sides = w > 0 ? [[x2 + head + 5, x2 + head + 5 + w], [x1 - 6 - w, x1 - 6]].filter(([lo, hi]) => lo >= plot.x && hi <= plot.x + plot.w + padRight) : [];
      const sideAt = (row) => sides.find(([lo, hi]) => [row - 1, row, row + 1].every((r) => r < 0 || r >= rows || free(top0, r, lo, hi)));
      const named = sides.length ? rowOrder.find((row) => free(top0, row, from, to) && sideAt(row)) ?? -1 : -1;
      const pick = at.map((li, k) => (k === 0 && named >= 0 ? named : rowOrder.find((row) => free(li, row, from, to)) ?? -1));
      if (pick.includes(-1)) { out.skipped++; continue; }
      const side = named >= 0 ? sideAt(named) : null;
      at.forEach((li, k) => used[li][pick[k]].push([from, to]));
      const rails = at.map((li, k) => ({ lane: li, y: rowY(li, pick[k]) }));
      const track = {
        session: s, x1: r1(x1), x2: r1(x2), rails, weight, head,
        tone: trackTone(s.max_severity), texture: trackTexture(s), mark: trackHead(s),
        point: x2 - x1 < 5, clipped: a < start, label: null,
      };
      if (side) {
        for (const r of [named - 1, named, named + 1]) if (r >= 0 && r < rows) used[top0][r].push(side);
        track.label = { x: r1(side[0]), y: rails[0].y, w };
        labelled.add(s.source);
      }
      out.tracks.push(track);
      added.push(track);
    }
    return added;
  };
  out.add(sessions);
  return out;
}

// Reading order for the keyboard: oldest visit first, then top lane first.
export function trackOrder(tracks) {
  return arr(tracks).map((t, i) => i).sort((a, b) => tracks[a].x2 - tracks[b].x2 || tracks[a].rails[0].y - tracks[b].rails[0].y || a - b);
}

// Quiet volume at the foot of a lane: the exact number of events per bucket
// on that decoy, on a square-root scale shared by every lane.
export function laneRipples(lanes, { start, end, x, size, height = 10 }) {
  const top = Math.max(1, ...lanes.flatMap((l) => l.buckets.map(total)));
  return lanes.map((l) => l.buckets.map((b) => {
    const t = ms(b.start);
    const n = total(b);
    if (!n || t + size <= start || t >= end) return null;
    const x1 = x(Math.max(t, start));
    const x2 = x(Math.min(t + size, end));
    const h = Math.max(1.5, Math.sqrt(n / top) * height);
    return { x: r1(x1), w: r1(Math.max(1, x2 - x1 - 1)), y: r1(l.y + l.h - h), h: r1(h), n };
  }).filter(Boolean));
}

// The volume strip: every bucket of the window, stacked by classification.
export function volumeLayout(buckets, { start, end, gutter = 0, padRight = 10, width, height }) {
  const list = arr(buckets);
  const w = Math.max(1, width - gutter - padRight);
  const top = Math.max(1, ...list.map(total));
  const at = (t) => gutter + clamp((t - start) / Math.max(1, end - start), 0, 1) * w;
  return {
    top,
    x: at,
    bars: list.map((b, i) => {
      const t = ms(b.start);
      const next = i + 1 < list.length ? ms(list[i + 1].start) : end;
      const x1 = at(t);
      const slot = Math.max(1, at(next) - x1);
      let y = height;
      const segments = ['interaction', 'canary_invocation', 'correlation_signal'].map((key) => {
        const n = Number(b[key]) || 0;
        if (!n) return null;
        const h = Math.max(1.5, (n / top) * (height - 2));
        y -= h;
        return { key, n, y: r1(y), h: r1(h) };
      }).filter(Boolean);
      return { i, start: t, end: next, x: r1(x1), slot: r1(slot), w: r1(Math.max(1, slot - 1.5)), total: total(b), segments };
    }),
  };
}

// Round times for an axis, aligned to the zone the operator reads in.
const STEPS = [1, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880].map((m) => m * 60e3);
export function timeTicks(start, end, max = 8, offsetMs = 0) {
  const span = end - start;
  if (!(span > 0)) return [];
  const step = STEPS.find((s) => span / s <= max) || Math.ceil(span / max / 86400e3) * 86400e3;
  const out = [];
  for (let t = Math.ceil((start + offsetMs) / step) * step - offsetMs; t <= end; t += step) out.push(t);
  return out.map((t) => ({ t, step }));
}

// ---- One visit, step by step --------------------------------------------------------

export const LONG_GAP_MS = 5 * 60 * 1000;
// What counts as a long pause depends on the visitor's own pace: over five
// minutes, and over four times the typical gap. The drawing and the list
// beside it cut at the same places.
export const pauseMs = (d) => Math.max(LONG_GAP_MS, 4 * (Number(d?.cadence?.median_gap_ms) || 0));

// Horizontal positions of a run of events: gaps on a log scale, so a burst
// and a pause both stay readable; a gap over `breakMs` is a fixed-width
// break that says how long it was.
export function compressTimes(gaps, { x0 = 0, width, breakMs = LONG_GAP_MS, breakWidth = 56, minStep = 0 } = {}) {
  const list = arr(gaps);
  if (!list.length) return { xs: [], breaks: [] };
  const units = list.map((g, i) => {
    if (i === 0) return 0;
    const n = Math.max(0, Number(g) || 0);
    return n > breakMs ? -1 : 0.55 + Math.log10(1 + n / 100);
  });
  const nBreaks = units.filter((u) => u === -1).length;
  // Breaks give way when there are many, so the steps keep most of the room.
  const bw = nBreaks ? Math.min(breakWidth, (width * 0.5) / nBreaks) : 0;
  const steps = units.filter((u, i) => i > 0 && u !== -1);
  const sum = steps.reduce((a, u) => a + u, 0) || 1;
  const room = Math.max(1, width - nBreaks * bw);
  const free = Math.max(0, room - steps.length * minStep);
  let x = x0;
  const xs = [];
  const breaks = [];
  list.forEach((g, i) => {
    if (i > 0) {
      if (units[i] === -1) {
        breaks.push({ i, x1: r1(x), x2: r1(x + bw), ms: Number(g) });
        x += bw;
      } else {
        x += (free > 0 ? minStep : room / Math.max(1, steps.length)) + (units[i] / sum) * free;
      }
    }
    xs.push(r1(x));
  });
  return { xs, breaks };
}

// A session's own track: real steps at their real order, on the decoys the
// session touched. Correlation signals are the console's conclusions, not
// something the visitor did, so they sit on a line of their own above the
// decoys and the track never passes through them. `drop` lowers the track in
// its lane, where the lane's name sits inside it (phones).
export function sessionLayout(d, { width, gutter = 0, padRight = 18, laneHeight = 40, laneGap = 3, top = 0, signalHeight = 26, stageHeight = 24, drop = 0 } = {}) {
  const timeline = arr(d?.timeline);
  const isSignal = (e) => e?.classification === 'correlation_signal';
  const order = [];
  for (const e of timeline) {
    if (isSignal(e) || !e?.sensor || order.some((l) => l.key === e.sensor)) continue;
    order.push({ key: e.sensor, kind: e.kind || '' });
  }
  order.sort((a, b) => surfaceOrder(a.kind) - surfaceOrder(b.kind));
  const phases = arr(d?.phases);
  const signals = timeline.some(isSignal);
  const y0 = top + (phases.length ? stageHeight : 0) + (signals ? signalHeight : 0);
  const lanes = order.map((l, i) => ({ ...l, y: y0 + i * (laneHeight + laneGap), h: laneHeight, steps: 0 }));
  const height = y0 + lanes.length * (laneHeight + laneGap) - (lanes.length ? laneGap : 0);
  const plot = { x: gutter + 14, w: Math.max(1, width - gutter - 14 - padRight) };
  const breakMs = pauseMs(d);
  const { xs, breaks } = compressTimes(timeline.map((e) => e.gap_ms), { x0: plot.x, width: plot.w, breakMs, minStep: Math.min(9, plot.w / Math.max(1, timeline.length) * 0.6) });
  const laneOf = new Map(lanes.map((l, i) => [l.key, i]));
  let gapMin = Infinity;
  xs.forEach((v, i) => { if (i) gapMin = Math.min(gapMin, v - xs[i - 1]); });
  const r = clamp((Number.isFinite(gapMin) ? gapMin : 14) / 2 - 0.5, 2.5, 5.5);
  const steps = timeline.map((e, i) => {
    const lane = isSignal(e) ? -1 : laneOf.get(e.sensor) ?? -1;
    if (lane >= 0) lanes[lane].steps++;
    return { i, x: xs[i], y: lane < 0 ? r1(y0 - signalHeight / 2) : r1(lanes[lane].y + laneHeight / 2 + drop), lane, signal: isSignal(e), cls: e.classification, r, ev: e };
  });
  // The line: along a lane until the next step on another decoy, then across
  // to it. Quiet breaks are drawn as gaps in the line.
  const moves = steps.filter((s) => s.lane >= 0);
  const segments = [];
  let points = [];
  moves.forEach((s, k) => {
    if (k === 0) { points = [[s.x, s.y]]; return; }
    const p = moves[k - 1];
    const quiet = breaks.some((b) => b.x1 >= p.x - 0.05 && b.x2 <= s.x + 0.05);
    if (quiet) {
      segments.push({ points, quiet: false });
      segments.push({ points: route(p, s), quiet: true });
      points = [[s.x, s.y]];
      return;
    }
    points.push(...route(p, s).slice(1));
  });
  if (points.length) segments.push({ points, quiet: false });
  return { width, height, y0, top, plot, lanes, steps, breaks, segments: segments.filter((s) => s.points.length > 1), stages: stageSpans(steps, phases, plot), signals, r };
}

function route(p, s) {
  if (p.y === s.y) return [[p.x, p.y], [s.x, s.y]];
  const mid = r1(p.x + (s.x - p.x) / 2);
  return [[p.x, p.y], [mid, p.y], [mid, s.y], [s.x, s.y]];
}

// Points as a path whose corners are rounded.
export function roundedPath(points, radius = 5) {
  if (!points.length) return '';
  let d = `M${r1(points[0][0])} ${r1(points[0][1])}`;
  for (let i = 1; i < points.length; i++) {
    const [x, y] = points[i];
    const next = points[i + 1];
    if (!next) { d += `L${r1(x)} ${r1(y)}`; break; }
    const [px, py] = points[i - 1];
    const a = Math.hypot(x - px, y - py);
    const b = Math.hypot(next[0] - x, next[1] - y);
    const rr = Math.min(radius, a / 2, b / 2);
    if (rr < 0.5) { d += `L${r1(x)} ${r1(y)}`; continue; }
    d += `L${r1(x - ((x - px) / a) * rr)} ${r1(y - ((y - py) / a) * rr)}Q${r1(x)} ${r1(y)} ${r1(x + ((next[0] - x) / b) * rr)} ${r1(y + ((next[1] - y) / b) * rr)}`;
  }
  return d;
}

// Stages over the steps they cover, meeting halfway between neighbours.
// Phase event ids are bare ids into the same timeline and can repeat across
// origins, so each is used once, in order.
function stageSpans(steps, phases, plot) {
  const queue = new Map();
  phases.forEach((p, pi) => {
    for (const id of arr(p?.event_ids)) {
      if (!queue.has(id)) queue.set(id, []);
      queue.get(id).push(pi);
    }
  });
  const spans = [];
  for (const s of steps) {
    const pi = queue.get(s.ev?.event_id)?.shift() ?? -1;
    const last = spans[spans.length - 1];
    if (last && last.phase === pi) { last.b = s.x; last.count++; } else spans.push({ phase: pi, stage: phases[pi]?.stage || '', a: s.x, b: s.x, count: 1 });
  }
  return spans.map((sp, i) => ({
    stage: sp.stage, count: sp.count,
    x1: i ? r1((spans[i - 1].b + sp.a) / 2) : r1(plot.x - 8),
    x2: i + 1 < spans.length ? r1((sp.b + spans[i + 1].a) / 2) : r1(plot.x + plot.w + 8),
  }));
}

// ---- Many visits, one route -----------------------------------------------------------

// A campaign: one row per visit, every row starting at its own first step.
// Times are the offsets the server measured (step_marks), on one compressed
// scale, and a strand joins the same step between neighbouring rows, so a
// shared route reads as parallel strands and a different pace as a slant.
export function campaignLayout({ sessions, steps }, { width, gutter = 0, padRight = 24, rowHeight = 34, top = 0 } = {}) {
  const rowsIn = arr(sessions).map((s) => ({ s, marks: arr(s?.step_marks).filter((m) => Number.isInteger(m?.index) && Number.isFinite(Number(m?.offset_ms))).sort((a, b) => a.index - b.index) }));
  const n = arr(steps).length;
  const plot = { x: gutter + 10, w: Math.max(1, width - gutter - 10 - padRight) };
  const f = (t) => Math.log10(1 + Math.max(0, t) / 400);
  const far = Math.max(1, ...rowsIn.flatMap((r) => r.marks.map((m) => Number(m.offset_ms))));
  // Half order, half time: steps never pile on one another even when they
  // came within a second, and a slow visit still leans to the right.
  const x = (index, t) => r1(plot.x + (0.45 * (n > 1 ? index / (n - 1) : 0) + 0.55 * (f(t) / f(far))) * plot.w);
  const rows = rowsIn.map((r, i) => {
    const y = r1(top + i * rowHeight + rowHeight / 2);
    const marks = r.marks.map((m) => ({ index: m.index, t: Number(m.offset_ms), x: x(m.index, Number(m.offset_ms)), y }));
    return { session: r.s, y, marks, missing: Array.from({ length: n }, (_, k) => k).filter((k) => !marks.some((m) => m.index === k)) };
  });
  const strands = [];
  for (let k = 0; k < n; k++) {
    let prev = null;
    for (const row of rows) {
      const m = row.marks.find((q) => q.index === k);
      if (m && prev) strands.push({ index: k, x1: prev.x, y1: prev.y, x2: m.x, y2: m.y });
      prev = m || null;
    }
  }
  return { rows, strands, plot, height: top + rows.length * rowHeight };
}

// ---- Glyph ------------------------------------------------------------------------

// A visit at the size of a word. Always four lanes in the same order, so a
// shape is comparable from row to row; the length is the duration on a log
// scale from one second to six hours.
export function glyphLayout(s, { width = 72, height = 20 } = {}) {
  const kinds = new Set(arr(s?.sensor_kinds));
  const lanes = SURFACES.map((kind, i) => ({ kind, y: r1(2.5 + (i * (height - 5)) / (SURFACES.length - 1)), on: kinds.has(kind) }));
  const dur = Math.max(0, Number(s?.duration_ms) || 0);
  const f = dur < 1000 ? 0 : clamp(Math.log10(dur / 1000) / Math.log10(21600), 0.06, 1);
  const x1 = 4;
  const x2 = r1(x1 + f * (width - 12));
  const weight = Math.min(2, trackWeight(s?.max_severity));
  const ys = lanes.filter((l) => l.on).map((l) => l.y);
  return { width, height, lanes, x1, x2, ys, weight, tone: trackTone(s?.max_severity), texture: trackTexture(s), mark: trackHead(s) };
}
