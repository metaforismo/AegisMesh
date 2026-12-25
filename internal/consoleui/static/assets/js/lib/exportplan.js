// What a download would hold, before it is asked for (contract r12,
// GET /export/plan): how many events or addresses, how large each format is,
// what does not fit and what is left out. Pure; ui/downloads.js draws it.

import { formatCount, formatMoment, formatBytes } from './format.js';
import { plural } from './insight.js';
import { readPeriod } from './coverage.js';
import { reasonWords } from './download.js';

const natural = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
const FORMAT = /^[a-z][a-z0-9-]{1,30}$/;
const files = (list) => new Map((Array.isArray(list) ? list : []).filter((f) => f && FORMAT.test(f.format)).map((f) => [f.format, { bytes: natural(f.bytes), fits: f.fits !== false, reason: f.reason === 'too_large' ? 'too_large' : 'unavailable', name: typeof f.name === 'string' ? f.name : '' }]));
const INCLUDES = ['visits', 'visitors'];
const count = (v) => (Number.isInteger(v) && v >= 0 ? v : null);

export function readPlan(raw) {
  if (!raw || typeof raw !== 'object' || !raw.events || !raw.addresses) return null;
  const e = raw.events;
  const a = raw.addresses;
  return {
    // Which of the two readings of a filter this is; '' without a filter and
    // from a server that knows only the first.
    include: INCLUDES.includes(raw.include) ? raw.include : '',
    scope: typeof raw.scope === 'string' ? raw.scope.replace(/[^\x20-\x7e]/g, '').trim().slice(0, 300) : '',
    limits: { events: natural(raw.limits?.events_per_file), bytes: natural(raw.limits?.bytes_per_file) },
    events: { total: natural(e.total), visitor: natural(e.visitor_events), signals: natural(e.tool_signals), period: readPeriod(e.period), files: files(e.files) },
    addresses: {
      keys: natural(a.source_keys), included: natural(a.included), merged: natural(a.merged), notAddress: natural(a.not_an_address), notGlobal: natural(a.not_global),
      reasons: a.not_global_reasons && typeof a.not_global_reasons === 'object' ? a.not_global_reasons : {}, 
      // Those whose events are all gone; null when the server does not say.
      onlyRemembered: count(a.only_remembered), undecided: natural(a.undecided), period: readPeriod(a.period), files: files(a.files),
    },
  };
}

const early = (p) => (p && !p.complete ? p.note || (p.from ? `It covers only what is at hand, from ${formatMoment(p.from)}.` : 'It may not cover everything.') : '');

// "359 addresses. Left out: 1 of this machine."
export function addressPlan(plan) {
  const a = plan.addresses;
  const out = [
    a.notGlobal ? reasonWords(a.reasons) || plural(a.notGlobal, 'address', 'addresses') : '',
    a.notAddress ? `${plural(a.notAddress, 'source')} without an IP address` : '',
  ].filter(Boolean);
  return [
    `${plural(a.included, 'address', 'addresses')}.`,
    // Of the visits that match, the count is about those visits: the address
    // may well have others whose events are at hand.
    !a.onlyRemembered ? '' : plan.include === 'visits'
      ? `The matching visits of ${a.onlyRemembered < a.included ? `${formatCount(a.onlyRemembered)} of them` : 'all of them'} can no longer be opened here: only a summary is remembered.`
      : `${a.onlyRemembered < a.included ? `${formatCount(a.onlyRemembered)} of them` : 'They'} can no longer be opened here: only a summary is remembered.`,
    out.length ? `Left out: ${out.join(', ')}.` : '',
    a.merged ? `${plural(a.merged, 'second spelling')} of an address already listed ${a.merged === 1 ? 'was' : 'were'} joined to it.` : '',
    a.undecided ? `${formatCount(a.undecided)} more could not be judged by this filter, so ${a.undecided === 1 ? 'it is' : 'they are'} not in the file.` : '',
    early(a.period),
  ].filter(Boolean).join(' ');
}

// "706 events of visitors and 267 signals AegisMesh wrote."
export function eventPlan(plan) {
  const e = plan.events;
  return [
    e.signals ? `${plural(e.visitor, 'event')} from visitors and ${plural(e.signals, 'signal')} AegisMesh wrote about them.` : `${plural(e.total, 'event')}.`,
    early(e.period),
  ].filter(Boolean).join(' ');
}

export const sizeText = (f) => (f ? formatBytes(f.bytes) : '');

// Why a format cannot be had, as a sentence, or ''. The server sends a code
// and its limits.
export function whyNot(f, plan) {
  if (!f || f.fits) return '';
  if (f.reason === 'too_large') return `More than one file can hold (${formatCount(plan.limits.events)} events, ${formatBytes(plan.limits.bytes)}).`;
  return 'Some of this evidence cannot be exported.';
}
