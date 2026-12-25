// The product's one drawing, as geometry: a visit is a TRACK across the
// decoys it touched. Four scales share this grammar: the field (every recent
// visit), a campaign (visits aligned to their first step), a session (one
// track, step by step) and the glyph (a track small enough for a table row).
//
// Vertical position is the decoy or surface; horizontal is time. Severity
// sets the weight of the line and, once a visit has any length, the
// automation reading sets its texture. Against a day most visits have none:
// a median visit lasts half a minute, a third of a pixel. Those are drawn as
// a short upright STROKE in every lane they touched, stacked around the
// lane's middle like a reading on a seismograph: a burst grows tall, and
// severity sets how tall and heavy each stroke is.
//
// Pure: numbers in, numbers out. The rule every function keeps is that
// nothing is drawn that the API did not say. A session list gives surfaces,
// first and last seen, severity and a reading, but not the steps, so a
// listed visit is a span over its lanes with no marks inside it.

import { severityRank, isDecoyKind, surfacesOf, decoysOf } from './taxonomy.js';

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

// The parts of a visit whose client changed what it called itself (contract
// r12, third part): from which step each runs, its pace and its own reading.
// Null for a visit that has none, and from a server that does not say. A step
// index is -1 past the steps that are at hand.
export function visitParts(d) {
  const list = arr(d?.parts).filter((p) => p && typeof p === 'object' && typeof p.client === 'string' && Number.isFinite(Date.parse(p.first_seen)));
  if (list.length < 2) return null;
  const timeline = arr(d.timeline);
  let from = 0;
  const parts = list.map((p, i) => {
    const at = Date.parse(p.first_seen);
    const start = i ? timeline.findIndex((e, k) => k >= from && e?.classification !== 'correlation_signal' && Date.parse(e?.time) >= at) : 0;
    if (start >= 0) from = start + (i ? 1 : 0);
    return { client: p.client, start, end: -1, first: p.first_seen, last: p.last_seen, gap: Number.isFinite(p.gap_before_ms) ? p.gap_before_ms : null, cadence: p.cadence && typeof p.cadence === 'object' ? p.cadence : {}, reading: p.reading && typeof p.reading === 'object' ? p.reading : null, texture: trackTexture({ actor: p.reading }) };
  });
  const open = d.parts_truncated === true;
  parts.forEach((p, i) => { if (p.start >= 0) p.end = i + 1 < parts.length ? (parts[i + 1].start > 0 ? parts[i + 1].start - 1 : timeline.length - 1) : open || d.timeline_truncated ? -1 : timeline.length - 1; });
  return { changes: Number.isInteger(d.client_changes) && d.client_changes > 0 ? d.client_changes : parts.length - 1, truncated: open, parts };
}

// Dash pattern for a texture at a line weight (butt caps, SVG units).
export function trackDash(texture, weight = 1.5) {
  const w = Math.max(1, weight);
  if (texture === 'auto') return `${r1(w + 3)} ${r1(w + 1)}`;
  if (texture === 'agent') return `${r1(w * 2 + 5)} ${r1(w + 1)} ${r1(w * 0.75 + 0.5)} ${r1(w + 1)}`;
  return '';
}

// The one mark a listed visit can carry: it touched a canary. It says "this
// visit included one", not "it happened here". Correlation is no mark: the
// signals are the console's conclusions, and nearly every visit has some.
export function trackHead(s) {
  return Number(s?.classification_counts?.canary_invocation) > 0 ? 'canary_invocation' : '';
}

// Width and height of a visit's stroke in the field.
const STROKES = { quiet: [2, 6], medium: [2.5, 8], high: [3, 11], critical: [4, 17] };
export const strokeOf = (tone, scale = 1) => (STROKES[tone] || STROKES.quiet).map((n) => r1(n * scale));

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
// the correlation engine is listed there too and is not a decoy.
export function fieldLanes(bySensor, sessions, { max = 8 } = {}) {
  const sensors = arr(bySensor).filter((s) => s && typeof s.sensor_id === 'string' && isDecoyKind(s.kind));
  const seen = new Set(sensors.map((s) => s.sensor_id));
  const perDecoy = sensors.length > 0 && sensors.length <= max;
  if (perDecoy) {
    const lanes = sensors
      .map((s) => ({ key: s.sensor_id, kind: s.kind, by: 'decoy', events: Number(s.events) || 0, buckets: arr(s.buckets) }))
      .sort((a, b) => surfaceOrder(a.kind) - surfaceOrder(b.kind) || b.events - a.events || (a.key < b.key ? -1 : 1));
    // Every listed visit must land somewhere: a decoy the overview did not
    // list sends the field back to surfaces.
    if (arr(sessions).every((v) => !surfacesOf(v).length || decoysOf(v).some((id) => seen.has(id)))) return lanes;
  }
  const kinds = new Set([...sensors.map((s) => s.kind), ...arr(sessions).flatMap(surfacesOf)]);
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
  const keys = new Set(lanes[0]?.by === 'decoy' ? decoysOf(s) : surfacesOf(s));
  return lanes.map((l, i) => (keys.has(l.key) ? i : -1)).filter((i) => i >= 0);
};

// ---- The field -------------------------------------------------------------------

// Rows above the lanes: names, then the marks under them.
const NAME_ROW = 20;
const MARK_ROW = 12;

// Part of the window the lanes show. Sessions are rebuilt from the newest
// events only, so on a busy console every known visit can sit in the last
// hour or two of the day; drawing them against the whole day would crush
// them into a corner. Then the lanes open on the known part and the volume
// strip under them keeps the whole window. `coming` is how many visits will
// be listed once every page is in: the first page alone reaches back less
// far, and the lanes should not open narrow only to be too narrow later.
// `floor` is the earliest time any of them can start (see scanFloor).
export function fieldRange(sessions, start, end, { min = 0.5, coming = 0, floor = start } = {}) {
  const firsts = arr(sessions).map((s) => ms(s?.first_seen)).filter(Number.isFinite);
  if (!firsts.length || !(end > start)) return { start, end, zoomed: false };
  const from = Math.max(start, Math.min(...firsts));
  const reach = Math.max(end - from, Math.min(end - floor, (end - from) * Math.max(1, coming / firsts.length)));
  if (reach >= (end - start) * min || end - from < 60e3) return { start, end, zoomed: false };
  // An estimate of what is still to come gets a wider margin.
  return { start: Math.max(start, end - reach * (reach > end - from ? 1.12 : 1.04)), end, zoomed: true };
}

// From this width on a visit's stroke has a tail as long as the visit.
const SPAN_PX = 9;

// Visits are rebuilt from the newest `scanned` events. Counting the buckets
// back from now says how far that reaches.
export function scanFloor(buckets, scanned, start) {
  if (!(scanned > 0)) return start;
  let left = scanned;
  for (const b of [...arr(buckets)].reverse()) {
    left -= total(b);
    if (left <= 0) return Math.max(start, ms(b.start) || start);
  }
  return start;
}

// Place visits in the lanes, most telling first and nearest the middle.
// Nothing is moved in time and nothing is overdrawn: a visit that finds no
// free place in every lane it touched is left out and counted.
//
// A visit is a stroke in each lane it touched; one with length also has a
// tail, from its first event to its last. What joins the lanes of one
// visit is its UPRIGHT. Hundreds of them would read as a barcode, so at rest
// only named visits show theirs, rising above the lanes to the name; the UI
// shows the others when a visit is pointed at.
export function fieldLayout({
  sessions, lanes, start, end, width, laneHeight = 72, laneGap = 3, gutter = 0, padRight = 10, inset = 0,
  scale = 1, maxTracks = 700, labels = 0, labelWidth = () => 0, nameRows = 1, nameQuiet = false,
}) {
  const plot = { x: gutter, w: Math.max(1, width - gutter - padRight) };
  const span = Math.max(1, end - start);
  const x = (t) => plot.x + clamp((t - start) / span, 0, 1) * plot.w;
  const top = nameRows * NAME_ROW + MARK_ROW;
  // `inset` keeps strokes out from under a name written inside the lane.
  const tall = laneHeight - inset;
  const laneY = (i) => top + i * (laneHeight + laneGap);
  const midY = (i) => laneY(i) + inset + tall / 2;
  // Boxes already taken, per lane, found again by column.
  const COL = 8;
  const taken = arr(lanes).map(() => new Map());
  const columns = (a, b) => Array.from({ length: Math.floor(b / COL) - Math.floor(a / COL) + 1 }, (_, i) => Math.floor(a / COL) + i);
  const take = (li, box) => { 
    for (const c of columns(box.a, box.b)) {
      if (!taken[li].has(c)) taken[li].set(c, []);
      taken[li].get(c).push(box);
    }
  };
  // The free place nearest the middle of a lane, as an offset from it.
  const place = (li, shape) => {
    const near = shape.map(({ a, b }) => {
      const out = [];
      for (const c of columns(a, b)) for (const q of taken[li].get(c) || []) if (q.a < b && q.b > a) out.push(q);
      return out;
    });
    const room = tall / 2 - 2 - shape[0].h / 2;
    for (let d = 0; d <= room; d += 1.5) {
      for (const off of d ? [-d, d] : [0]) if (shape.every(({ h }, i) => near[i].every((q) => off + h / 2 + 1 <= q.lo || off - h / 2 - 1 >= q.hi))) return off;
    }
    return null;
  };
  const named = [];

  const out = {
    lanes: arr(lanes).map((l, i) => ({ ...l, y: laneY(i), h: laneHeight, mid: r1(midY(i)), tall })),
    top, height: top + arr(lanes).length * (laneHeight + laneGap) - (arr(lanes).length ? laneGap : 0),
    plot, scale, tracks: [], considered: 0, skipped: 0, outside: 0, x,
  };
  // One label per source: naming the same visitor twice says nothing new.
  const labelled = new Set();

  // A name stands beside the top of its upright, on either side.
  const nameAt = (s, x0) => {
    if (labelled.size >= labels || labelled.has(s.source)) return null;
    // A name says "start here", unless there is room to name everyone.
    if (!nameQuiet && severityRank(s.max_severity) < severityRank('high')) return null;
    const w = labelWidth(s);
    if (!(w > 0)) return null;
    for (let row = nameRows - 1; row >= 0; row--) {
      for (const lo of [x0 - 1, x0 + 1 - w]) {
        if (lo < plot.x - 1 || lo + w > plot.x + plot.w + padRight) continue;
        // Clear of names on this row, of uprights that pass it on their way
        // to a higher one, and of the names its own upright passes.
        const fits = named.every((o) => (o.row === row ? lo + w + 4 <= o.lo || lo - 4 >= o.hi : o.row < row ? o.x0 < lo - 3 || o.x0 > lo + w + 3 : x0 < o.lo - 3 || x0 > o.hi + 3));
        if (!fits) continue;
        named.push({ row, lo, hi: lo + w, x0 });
        labelled.add(s.source);
        return { x: r1(lo), y: r1(row * NAME_ROW + NAME_ROW / 2), w };
      }
    }
    return null;
  };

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
      const tone = trackTone(s.max_severity);
      const long = x(b) - x(a) >= SPAN_PX;
      const [sw, sh] = strokeOf(tone, scale);
      const weight = Math.min(2.5, trackWeight(s.max_severity)) * scale;
      const x1 = long ? x(a) : (x(a) + x(b)) / 2;
      const x2 = long ? x(b) : x1;
      const shape = [{ a: x1 - sw / 2 - 0.5, b: x1 + sw / 2 + 0.5, h: sh }];
      if (long) shape.push({ a: x1, b: x2 + 3, h: weight + 2 });
      const offs = at.map((li) => place(li, shape));
      if (offs.includes(null)) { out.skipped++; continue; }
      at.forEach((li, k) => shape.forEach(({ a: from, b: to, h }) => take(li, { a: from, b: to, lo: offs[k] - h / 2, hi: offs[k] + h / 2 })));
      const rails = at.map((li, k) => ({ lane: li, y: r1(midY(li) + offs[k]), h: r1(sh) }));
      const label = nameAt(s, x1);
      const cls = trackHead(s);
      const track = {
        session: s, long, x1: r1(x1), x2: r1(x2), rails, weight: r1(weight), tone, texture: trackTexture(s),
        upright: { y1: label ? label.y : r1(top - MARK_ROW / 2), y2: rails[rails.length - 1].y },
        mark: cls ? { cls, x: r1(x1), y: r1(top - MARK_ROW / 2) } : null, clipped: a < start, label,
      };
      out.tracks.push(track);
      added.push(track);
    }
    return added;
  };
  out.add(sessions);
  return out;
}

// What the field shows and what it leaves out, by severity: with more visits
// than room the severe ones come first, and the note says how many of each
// are missing.
export function fieldTally(layout, listed) {
  const shown = new Set(arr(layout?.tracks).map((t) => t.session.id));
  const groups = [['critical', (t) => t === 'critical'], ['high', (t) => t === 'high'], ['other', (t) => t !== 'critical' && t !== 'high']];
  return groups.map(([key, is]) => {
    const all = arr(listed).filter((s) => is(trackTone(s.max_severity)));
    return { key, drawn: all.filter((s) => shown.has(s.id)).length, of: all.length };
  }).filter((g) => g.of > 0);
}

// Reading order for the keyboard: oldest visit first, then top lane first.
export function trackOrder(tracks) {
  return arr(tracks).map((t, i) => i).sort((a, b) => tracks[a].x2 - tracks[b].x2 || tracks[a].rails[0].y - tracks[b].rails[0].y || a - b);
}

// How busy each decoy was, behind the visits: the exact number of events per
// bucket, as a band around the lane's middle, on a square-root scale shared
// by every lane so one lane can be compared with the next.
export function laneRipples(lanes, { start, end, x, size, fill = 0.94 }) {
  const top = Math.max(1, ...lanes.flatMap((l) => l.buckets.map(total)));
  return lanes.map((l) => l.buckets.map((b) => {
    const t = ms(b.start);
    const n = total(b);
    if (!n || t + size <= start || t >= end) return null;
    const x1 = x(Math.max(t, start));
    const x2 = x(Math.min(t + size, end));
    const h = Math.max(1.5, Math.sqrt(n / top) * l.tall * fill);
    return { x: r1(x1), w: r1(Math.max(1, x2 - x1)), y: r1(l.mid - h / 2), h: r1(h), n };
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
  // Where the client changed what it called itself, the line starts anew, so
  // each part can carry the texture of its own reading.
  const parts = visitParts(d)?.parts || [];
  const starts = parts.map((p) => p.start).filter((i) => i > 0);
  const partOf = (s) => starts.filter((i) => i <= s.i).length;
  const moves = steps.filter((s) => s.lane >= 0);
  const segments = [];
  let points = [];
  moves.forEach((s, k) => {
    if (k === 0) { points = [[s.x, s.y]]; return; }
    const p = moves[k - 1];
    const quiet = breaks.some((b) => b.x1 >= p.x - 0.05 && b.x2 <= s.x + 0.05);
    if (quiet) {
      segments.push({ points, quiet: false, part: partOf(p) });
      segments.push({ points: route(p, s), quiet: true, part: partOf(p) });
      points = [[s.x, s.y]];
      return;
    }
    if (partOf(p) !== partOf(s)) {
      segments.push({ points, quiet: false, part: partOf(p) });
      segments.push({ points: route(p, s), quiet: false, part: partOf(s) });
      points = [[s.x, s.y]];
      return;
    }
    points.push(...route(p, s).slice(1));
  });
  if (points.length) segments.push({ points, quiet: false, part: partOf(moves[moves.length - 1]) });
  // Between the last step of one part and the first of the next; inside the
  // quiet when there was one.
  const changes = parts.filter((p) => p.start > 0 && steps[p.start]).map((p) => {
    const [a, b] = [steps[p.start - 1].x, steps[p.start].x];
    const quiet = breaks.find((x) => x.x1 >= a - 0.05 && x.x2 <= b + 0.05);
    return { x: r1((a + b) / 2), client: p.client, ms: quiet ? quiet.ms : 0 };
  });
  return { width, height, y0, top, plot, lanes, steps, breaks, changes, segments: segments.filter((s) => s.points.length > 1), stages: stageSpans(steps, phases, plot), signals, r };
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
// shape is comparable from row to row. The rails run the full width: which
// decoys and how it reads is what a glyph can show at this size, and the
// duration is in the words beside it. The canary mark sits on the closing
// upright, not on a lane: the list does not say which decoy it was on.
export function glyphLayout(s, { width = 72, height = 20 } = {}) {
  const kinds = new Set(surfacesOf(s));
  const lanes = SURFACES.map((kind, i) => ({ kind, y: r1(2.5 + (i * (height - 5)) / (SURFACES.length - 1)), on: kinds.has(kind) }));
  const ys = lanes.filter((l) => l.on).map((l) => l.y);
  const cls = trackHead(s);
  const x1 = 1.5;
  const x2 = cls ? width - 5 : width - 1.5;
  const mark = cls && ys.length ? { cls, x: x2, y: r1((ys[0] + ys[ys.length - 1]) / 2) } : null;
  return { width, height, lanes, x1, x2, ys, weight: Math.min(2.5, trackWeight(s?.max_severity)), tone: trackTone(s?.max_severity), texture: trackTexture(s), mark };
}
