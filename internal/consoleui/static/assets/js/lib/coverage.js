// What a figure covers (contract r11, `window_coverage`). The server says
// from when the evidence behind a number can be read, and what keeps older
// evidence out of reach. A window that is only partly readable is named by
// where it really starts, never by its length. Pure.

import { dayLabel, formatCount, formatMoment, parseTime } from './format.js';

const STATUSES = ['full', 'partial', 'unknown'];

// Why older evidence is out of reach, in one sentence each.
export const LIMITS = Object.freeze({
  index_event_limit: 'The console holds a set number of the newest events in memory, and that is full.',
  index_byte_budget: 'The console holds at most 64 MiB of the newest events in memory, and that is full.',
  analysis_sample: 'Only the newest events are read for this.',
  history_unavailable: 'Stored history cannot be read back, so it starts when the process did.',
});

// A normalised coverage, or null from a server that does not send one.
export function readCoverage(raw) {
  if (!raw || typeof raw !== 'object' || !STATUSES.includes(raw.status)) return null;
  return {
    status: raw.status,
    oldest: parseTime(raw.oldest_readable) ? raw.oldest_readable : '',
    why: Object.hasOwn(LIMITS, raw.limited_by) ? raw.limited_by : '',
  };
}

export const isPartial = (c) => c?.status === 'partial';

// "in the last 24 hours", or "since Dec 23 11:38 UTC" when the window is not
// readable from its start. `words` maps a window to its phrase.
export function coveredWhen(c, phrase) {
  return isPartial(c) && c.oldest ? `since ${formatMoment(c.oldest)}` : phrase;
}

// Why a window is cut short, or ''. `what` names the figures it is about
// ("Visits") where the page has not already said from when they start.
export function coverageNote(c, what = '') {
  if (c?.status === 'unknown') return `Something may be missing. ${LIMITS.history_unavailable}`;
  if (!isPartial(c)) return '';
  const start = what ? `${what} start ${c.oldest ? formatMoment(c.oldest) : 'later than this window'}. ` : '';
  return `${start}${LIMITS[c.why] || 'Older evidence is out of reach here.'} Older evidence is still on disk.`;
}

// May this window be compared with the one before? Only a server that says
// the earlier window can be read in full allows it; `fallback` decides for a
// server that says nothing.
export function mayCompare(raw, fallback = false) {
  const c = readCoverage(raw);
  return c ? c.status === 'full' : Boolean(fallback);
}

// ---- Who came in a window (contract r12) --------------------------------------------

const natural = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
const stamp = (v) => (typeof v === 'string' && parseTime(v) ? v : '');
const NOTE_MAX = 400;
// A machine's timestamp inside a sentence is written as the console writes one.
const moments = (s) => s.replace(/\b\d{4}-\d{2}-\d{2}T[\d:.]+Z/g, (t) => (parseTime(t) ? formatMoment(t) : t));
const sentence = (v) => (typeof v === 'string' ? moments(v.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, ' ').trim().slice(0, NOTE_MAX)) : '');

// The time a figure stands for. `note` is the server's finished sentence and
// is there when something is missing.
export function readPeriod(raw) {
  if (!raw || typeof raw !== 'object') return null;
  return { since: stamp(raw.since), from: stamp(raw.covers_since) || stamp(raw.since), complete: raw.complete === true, note: sentence(raw.note) };
}

// Addresses that are not the internet's, which are part of every total.
export function readLocal(raw) {
  return { machine: natural(raw?.this_machine), other: natural(raw?.other), note: sentence(raw?.note) };
}

// Everybody who came in a window, also those whose events are gone: the one
// number of visitors every page shows. Null from an older server.
export function readVisitors(raw) {
  if (!raw || typeof raw !== 'object' || !Number.isInteger(raw.total) || raw.total < 0) return null;
  return { total: raw.total, bySeverity: raw.by_severity && typeof raw.by_severity === 'object' ? raw.by_severity : {}, gone: natural(raw.only_remembered), local: readLocal(raw.local), period: readPeriod(raw.period) };
}

// "1 of them this machine", or ''.
export function localWords(local) {
  return [local?.machine ? `${formatCount(local.machine)} of them this machine` : '', local?.other ? `${formatCount(local.other)} from your own networks` : ''].filter(Boolean).join(' and ');
}

// "since Dec 18", for a figure that covers another time than the ones beside
// it. Within the last two days the clock is needed too.
export function sinceText(time, now = Date.now()) {
  if (!stamp(time)) return '';
  return `since ${['Today', 'Yesterday'].includes(dayLabel(time, now)) ? formatMoment(time, now) : dayLabel(time, now)}`;
}
