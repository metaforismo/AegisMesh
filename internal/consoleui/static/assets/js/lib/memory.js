// What the console remembers about visitors beyond the events it can still
// read (contract r12, `visitor_memory`). It answers "was this address here
// before?" and only as far back as the memory is complete: "first visit since
// Dec 18", never "new" or "never seen". When nothing can be said, nothing is
// said. Memory figures already include the visits on screen, so the two are
// never added. Pure.

import { dayLabel, formatCount, formatMoment, parseTime } from './format.js';

const natural = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
const time = (v) => (typeof v === 'string' && parseTime(v) ? v : '');
const arr = (v) => (Array.isArray(v) ? v : []);
const plural = (n, one, many = `${one}s`) => `${formatCount(n)} ${n === 1 ? one : many}`;

export const SEEN = Object.freeze(['first_time', 'before', 'unknown']);

// The memory's own state, or null when there is none to speak of: an older
// server, or one where it is off. Every caller then leaves the feature out.
export function readMemory(raw) {
  if (!raw || typeof raw !== 'object' || (raw.state !== 'on' && raw.state !== 'unsaved')) return null;
  return {
    state: raw.state, reason: typeof raw.reason === 'string' ? raw.reason : '',
    since: time(raw.complete_since), countingSince: time(raw.counting_since),
    why: ['counting_start', 'gap', 'evictions', 'age_limit'].includes(raw.limited_by) ? raw.limited_by : '',
    sources: natural(raw.sources), limit: natural(raw.source_limit), perSource: natural(raw.visits_per_source),
    days: natural(raw.max_age_days), evicted: natural(raw.evicted_sources) || 0, refused: natural(raw.refused_events) || 0,
    unreadable: natural(raw.unreadable_records) || 0, unattributed: natural(raw.unattributed_events) || 0,
    fromEvidence: raw.built_from_evidence === true,
    gap: raw.gap && typeof raw.gap === 'object' && time(raw.gap.to) ? { from: time(raw.gap.from), to: raw.gap.to } : null,
  };
}

// A day in a sentence. Today and yesterday need the clock to mean anything
// as a limit, so there the moment is given.
const recent = (v, now) => ['Today', 'Yesterday'].includes(dayLabel(v, now));
export const sinceDay = (v, now = Date.now()) => (recent(v, now) ? formatMoment(v, now) : dayLabel(v, now));
export const onDay = (v, now = Date.now()) => (recent(v, now) ? dayLabel(v, now).toLowerCase() : `on ${dayLabel(v, now)}`);

const visitsText = (n, approx) => `${approx ? 'about ' : ''}${plural(n, 'visit')}`;

// What can be said about an address, as { key: 'first' | 'before', text }, or
// null. `first`, `visits` and `approx` come from the memory of that address.
// `at` says what `seen` is about: one visit's start, or a window's.
export function seenWords(seen, { first = '', visits = null, approx = false, at = 'visit' } = {}, mem = null, now = Date.now()) {
  if (seen === 'first_time') {
    if (!mem?.since) return null;
    const many = at === 'window' && Number(visits) > 1;
    return { key: 'first', text: many ? `First visits since ${sinceDay(mem.since, now)}, ${formatCount(visits)} so far` : `First visit since ${sinceDay(mem.since, now)}` };
  }
  if (seen !== 'before') return null;
  return { key: 'before', text: ['Seen before', time(first) ? `first ${onDay(first, now)}` : '', Number(visits) > 1 ? visitsText(visits, approx) : ''].filter(Boolean).join(', ') };
}

// In a table, where the mark says "before": "3 visits since Dec 21".
// Also for a first-timer with several visits, where the window (from `from`)
// is as long as the memory: then everybody is one, and the day says more.
export function seenBrief(s, mem, now = Date.now(), from = '') {
  const words = sourceSeen(s, mem, now);
  const plain = words?.key === 'first' && Number(s.memory?.visits) > 1 && !reachesPast(mem, from);
  if ((words?.key !== 'before' && !plain) || !time(s.memory?.first_seen)) return words;
  return { key: 'before', text: `${visitsText(Number(s.memory.visits) || 1, s.memory.visits_approximate === true)} since ${sinceDay(s.memory.first_seen, now)}` };
}

// The same, from the objects the server sends: a session's `visitor`, or a
// source's `seen` with its `memory`.
export const visitSeen = (visitor, mem, now) => seenWords(visitor?.seen, { first: visitor?.first_seen, visits: visitor?.visits }, mem, now);
export const sourceSeen = (s, mem, now) => seenWords(s?.seen, { first: s?.memory?.first_seen, visits: s?.memory?.visits, approx: s?.memory?.visits_approximate === true, at: 'window' }, mem, now);

// Where one visit stands among the others: "Visit 5 of 5, the previous one was on
// Dec 23." The first of several says that more came: that visitor returned.
// `earlier_visits` is null when it cannot be told.
export function visitPlace(visitor, now = Date.now()) {
  const n = natural(visitor?.visits);
  const before = natural(visitor?.earlier_visits);
  if (visitor?.seen === 'first_time' && n > 1) return `Visit 1 of ${formatCount(n)}, it came back later`;
  if (visitor?.seen !== 'before' || !n) return '';
  const last = time(visitor.previous_visit) ? `the previous one was ${onDay(visitor.previous_visit, now)}` : '';
  if (before === null || before >= n) return last ? `${last[0].toUpperCase()}${last.slice(1)}` : '';
  return [`Visit ${formatCount(before + 1)} of ${formatCount(n)}`, last].filter(Boolean).join(', ');
}

// How a count of visitors divides, or null when the server did not say or the
// memory cannot tell. `known` is false when it cannot tell for everybody.
export function seenSplit(raw, mem) {
  if (!mem || !raw || typeof raw !== 'object') return null;
  const [first, before, unknown] = SEEN.map((k) => natural(raw[k]) ?? 0);
  return first + before + unknown ? { first, before, unknown, known: unknown === 0 } : null;
}

// First or returning says something only where the memory reaches well past
// the window. When both begin together nearly everybody is a first-timer, and
// the number would tell the age of the memory and not anything about them.
const REACH = 12 * 3600e3;
export const reachesPast = (mem, from) => !from || !mem?.since || Date.parse(mem.since) < Date.parse(from) - REACH;

// "54 for the first time since Dec 18": beside a number of visitors who came
// in a window that starts at `from`.
export const firstTimers = (split, mem, now, from = '') => (split?.first && reachesPast(mem, from) && mem?.since ? `${formatCount(split.first)} for the first time since ${sinceDay(mem.since, now)}` : '');

// Why a window cannot be divided, where unknown is all or part of it.
export function unknownNote(split, mem, now) {
  if (!split || split.known || !mem?.since) return '';
  const all = split.first + split.before === 0;
  return `${all ? 'Whether any of them had been here before is not known' : `For ${formatCount(split.unknown)} of them it is not known whether they had been here before`}: visits are remembered in full since ${sinceDay(mem.since, now)}.`;
}

// ---- One remembered visit ------------------------------------------------------

// A remembered visit in the shape the drawings and the rows read. It keeps
// what a summary has: no steps, and no tool-call counts. `id` is empty when
// the visit can no longer be opened.
export function rememberedVisit(v, source = '') {
  const a = Date.parse(v?.first_seen);
  const b = Date.parse(v?.last_seen);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  const read = v.reading && typeof v.reading === 'object' ? v.reading : null;
  return {
    id: typeof v.session_id === 'string' ? v.session_id : '', source: typeof v.source === 'string' ? v.source : source,
    first_seen: v.first_seen, last_seen: v.last_seen, duration_ms: b - a, event_count: natural(v.event_count) ?? 0,
    max_severity: v.max_severity, sensors: arr(v.sensors), sensor_kinds: arr(v.sensor_kinds), rule_ids: arr(v.rule_ids),
    campaign_id: v.campaign_id, actor: { assessment: read?.assessment || 'inconclusive' },
    unread: !read, oldRules: read?.current === false,
  };
}
export const rememberedVisits = (memory, source = '') => arr(memory?.visit_list).map((v) => rememberedVisit(v, source)).filter(Boolean);

// ---- Its limits, in words ---------------------------------------------------------

const WHY = {
  counting_start: 'That is when it began counting.',
  gap: 'Before that is a period it may not have counted.',
  evictions: 'It was full, so the addresses seen longest ago were dropped.',
};

// "About this data": what the memory is, how far it reaches and what it
// cannot do.
export function memoryNotes(mem, now = Date.now()) {
  if (!mem) return [];
  const reach = mem.since ? `Every address that came since ${formatMoment(mem.since, now)} is remembered. ${mem.why === 'age_limit' ? `Older ones are forgotten after ${plural(mem.days ?? 0, 'day')}.` : WHY[mem.why] || ''}` : 'How far back it reaches is not known.';
  return [
    ['Seen before, or a first visit', `The console keeps a short summary of every address that reached a decoy, also when its events are gone. ${reach} “First visit” means none since then, not that the address never came. Where it cannot tell, nothing is said.`],
    ['What it cannot tell', 'It knows addresses, not people. The same person can return from another address and look like a first visit, and one address can be several people.'],
  ];
}

// What is wrong with it, in one sentence, or ''. POS-017 has the way out.
const TROUBLE = {
  encryption: 'It is lost when the process stops, because evidence is encrypted and it has no key to keep it with.',
  file_damaged: 'Its file is damaged, so it is lost when the process stops.',
  file_newer: 'Its file was written by a newer version, so it is lost when the process stops.',
  files_not_deleted: 'Old files of it could not be deleted, so it is lost when the process stops.',
  disk_low: 'The last save did not work: the disk is nearly full.',
  write_failed: 'The last save did not work.',
};
export const memoryTrouble = (mem) => (mem && Object.hasOwn(TROUBLE, mem.reason) ? TROUBLE[mem.reason] : '');
