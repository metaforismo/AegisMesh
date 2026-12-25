// Pure geometry for the hand-written SVG charts. No DOM here, so the layout
// math is unit-tested directly.

import { CLASSIFICATIONS } from './taxonomy.js';

export function bucketTotal(bucket) {
  let t = 0;
  for (const key of CLASSIFICATIONS) t += Math.max(0, Number(bucket?.[key]) || 0);
  return t;
}

// Per-bucket totals for one classification key, or all of them.
export function seriesOf(buckets, key) {
  const list = Array.isArray(buckets) ? buckets : [];
  return list.map((b) => (key ? Math.max(0, Number(b?.[key]) || 0) : bucketTotal(b)));
}

// Count timestamps into `n` equal bins over [start, end). Times outside the
// range are ignored (and counted in `outside`), never clamped into an edge
// bin, so a trace never shows activity that did not happen in its window.
export function binTimes(times, start, end, n) {
  const s = Number(start);
  const e = Number(end);
  const count = Math.max(1, Math.floor(Number(n) || 1));
  const bins = new Array(count).fill(0);
  let outside = 0;
  if (!(e > s)) return { bins, outside: (times || []).length };
  const size = (e - s) / count;
  for (const t of times || []) {
    const ms = typeof t === 'number' ? t : Date.parse(t);
    if (!Number.isFinite(ms) || ms < s || ms >= e) { outside++; continue; }
    bins[Math.min(count - 1, Math.floor((ms - s) / size))]++;
  }
  return { bins, outside };
}

// Time range a bucket covers, for "open these events": [start, next start).
// The API's `until` is inclusive, so the range ends one second before the
// next bucket starts. The last bucket ends at `end` (e.g. generated_at).
export function bucketRange(buckets, index, end) {
  const list = Array.isArray(buckets) ? buckets : [];
  const b = list[index];
  const since = Date.parse(b?.start);
  if (!Number.isFinite(since)) return null;
  let next = Date.parse(list[index + 1]?.start);
  if (!Number.isFinite(next)) {
    const prev = Date.parse(list[index - 1]?.start);
    const step = Number.isFinite(prev) ? since - prev : NaN;
    const fallback = Date.parse(end);
    next = Number.isFinite(step) ? since + step : fallback;
  }
  if (!Number.isFinite(next) || next <= since) return null;
  const iso = (ms) => new Date(ms).toISOString().replace('.000Z', 'Z');
  return { since: iso(since), until: iso(Math.max(since, next - 1000)) };
}

// Delays for a left-to-right entry wave: eased, so the wave starts quickly
// and settles, and capped at `total` ms however many bars there are.
export function waveDelays(n, total = 240) {
  const count = Math.max(0, Math.floor(Number(n) || 0));
  const out = [];
  for (let i = 0; i < count; i++) {
    const t = count > 1 ? i / (count - 1) : 0;
    out.push(Math.round(total * (1 - (1 - t) ** 2)));
  }
  return out;
}

// ---- Per-sensor series (overview.by_sensor[].buckets) -------------------------

// The contract caps by_sensor at this many entries; a sensor missing from a
// full list may simply be past the cap.
export const BY_SENSOR_CAP = 64;

const zeroBucket = (b) => ({ start: b?.start, interaction: 0, canary_invocation: 0, correlation_signal: 0 });

// One sensor's bucket series from an overview response.
//   { status: 'ok', buckets, events }  the server's series (or, for a sensor
//                                      with no events in the window, zeros
//                                      on the main series' starts)
//   { status: 'unsupported' }          an older server without per-sensor
//                                      buckets, or a sensor beyond the cap:
//                                      the caller falls back to listing events
export function sensorBuckets(overview, sensorId) {
  const list = Array.isArray(overview?.by_sensor) ? overview.by_sensor : null;
  if (!list) return { status: 'unsupported' };
  if (list.some((s) => !Array.isArray(s?.buckets))) return { status: 'unsupported' };
  const row = list.find((s) => s?.sensor_id === sensorId);
  if (row) return { status: 'ok', buckets: row.buckets, events: Number(row.events) || 0 };
  const main = Array.isArray(overview?.buckets) ? overview.buckets : [];
  // Absent from a full list: it may have events past the cap. Absent from an
  // empty list: an older server says nothing either way unless main exists.
  if (list.length >= BY_SENSOR_CAP || !main.length) return { status: 'unsupported' };
  return { status: 'ok', buckets: main.map(zeroBucket), events: 0 };
}

// Bucket series → activity trace geometry. Each bucket covers [start, next
// start); the last one is as long as the one before it (or ends at `end`
// when there is only one). Returns null when the starts cannot be read.
export function bucketTrace(buckets, { end } = {}) {
  const list = Array.isArray(buckets) ? buckets : [];
  if (!list.length) return null;
  const starts = list.map((b) => Date.parse(b?.start));
  if (starts.some((t) => !Number.isFinite(t))) return null;
  const start = starts[0];
  let stop;
  if (list.length > 1) {
    const step = starts[list.length - 1] - starts[list.length - 2];
    stop = starts[list.length - 1] + step;
  } else {
    stop = Date.parse(end);
  }
  if (!Number.isFinite(stop) || stop <= start) return null;
  const bins = seriesOf(list, '');
  return { bins, start, end: stop, total: bins.reduce((a, b) => a + b, 0) };
}

// Earliest time the console's index can speak for, from GET /node.
// - complete: the index holds all retained evidence, so quiet bins are quiet.
// - unavailable (evidence-at-rest encryption, or forwarded copies): the index
//   holds what arrived since the process started; earlier bins are unknown.
// - truncated: the index dropped its oldest entries; bins older than the
//   oldest indexed event are unknown.
// Unknown bins are drawn dashed, never as zero.
export function indexKnownFrom(node) {
  const index = node?.index;
  if (!index || index.history === 'complete') return -Infinity;
  const started = Date.parse(node?.started_at);
  const oldest = Date.parse(index.oldest);
  if (index.history === 'unavailable' && Number.isFinite(started)) return started;
  if (Number.isFinite(oldest)) return oldest;
  return Number.isFinite(started) ? started : -Infinity;
}
