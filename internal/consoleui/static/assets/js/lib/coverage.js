// What a figure covers (contract r11, `window_coverage`). The server says
// from when the evidence behind a number can be read, and what keeps older
// evidence out of reach. A window that is only partly readable is named by
// where it really starts, never by its length. Pure.

import { formatMoment, parseTime } from './format.js';

const STATUSES = ['full', 'partial', 'unknown'];

// Why older evidence is out of reach, in one sentence each.
export const LIMITS = Object.freeze({
  index_event_limit: 'The console holds a set number of the newest events in memory, and that is full.',
  index_byte_budget: 'The console holds at most 64 MiB of the newest events in memory, and that is full.',
  analysis_sample: 'Only the newest 8,192 events are read for this.',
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
