// Pure formatters. Times are shown in UTC by default: evidence is compared
// across machines and logs. An operator may choose local time in Settings
// (Preferences); then every absolute time carries its UTC offset, so a
// copied time is never ambiguous. The choice is module state set once by
// setTimeZone(); the default stays UTC.

const pad = (n, w = 2) => String(n).padStart(w, '0');

export const TIME_ZONES = Object.freeze(['utc', 'local']);
let zone = 'utc';

export function setTimeZone(value) {
  zone = TIME_ZONES.includes(value) ? value : 'utc';
  return zone;
}

export const timeZone = () => zone;

export function parseTime(value) {
  if (typeof value !== 'string' || value === '') return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : new Date(ms);
}

// Calendar fields in the chosen zone.
function fields(d) {
  return zone === 'local'
    ? { y: d.getFullYear(), mo: d.getMonth(), da: d.getDate(), h: d.getHours(), mi: d.getMinutes(), s: d.getSeconds() }
    : { y: d.getUTCFullYear(), mo: d.getUTCMonth(), da: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(), s: d.getUTCSeconds() };
}

// "UTC", or the local offset at that instant ("UTC+1", "UTC−3:30").
export function zoneLabel(d = new Date()) {
  if (zone !== 'local') return 'UTC';
  const off = -d.getTimezoneOffset();
  if (off === 0) return 'UTC+0';
  const sign = off > 0 ? '+' : '−';
  const a = Math.abs(off);
  return `UTC${sign}${Math.floor(a / 60)}${a % 60 ? `:${pad(a % 60)}` : ''}`;
}

// How the interface names the zone in captions ("times in UTC").
export const zoneName = () => (zone === 'local' ? 'local time' : 'UTC');

// "2026-11-14 09:03:44 UTC" (or "… 10:03:44 UTC+1" in local time)
export function formatDateTime(value) {
  const d = parseTime(value);
  if (!d) return '—';
  const f = fields(d);
  return `${f.y}-${pad(f.mo + 1)}-${pad(f.da)} ${pad(f.h)}:${pad(f.mi)}:${pad(f.s)} ${zoneLabel(d)}`;
}

// "09:03:44" — for dense tables where the date is implied by context.
export function formatClock(value) {
  const d = parseTime(value);
  if (!d) return '—';
  const f = fields(d);
  return `${pad(f.h)}:${pad(f.mi)}:${pad(f.s)}`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// "Dec 23 11:38 UTC": a moment inside a sentence, to the minute, with the
// year only when it is not this year's.
export function formatMoment(value, now = Date.now()) {
  const d = parseTime(value);
  if (!d) return '—';
  const f = fields(d);
  return `${MONTHS[f.mo]} ${f.da}${fields(new Date(now)).y === f.y ? '' : `, ${f.y}`} ${pad(f.h)}:${pad(f.mi)} ${zoneLabel(d)}`;
}

// Axis label for a bucket start, chosen by window length.
export function formatBucketLabel(value, window) {
  const d = parseTime(value);
  if (!d) return '';
  const f = fields(d);
  if (window === '7d') return `${MONTHS[f.mo]} ${f.da}`;
  return `${pad(f.h)}:${pad(f.mi)}`;
}

// After this many calendar days a relative time gives way to the date.
export const RELATIVE_DAYS = 7;

// Whole calendar days between two instants in the chosen zone.
function calendarDays(d, now) {
  const a = fields(d);
  const b = fields(new Date(now));
  return Math.round((Date.UTC(b.y, b.mo, b.da) - Date.UTC(a.y, a.mo, a.da)) / 86400e3);
}

// One humanised relative time everywhere: "just now", "45 s ago",
// "10 min ago", "2 h ago", "yesterday 14:03", "3 days ago", then the date
// ("Nov 14 09:03", with the year when it is not this year's). Calendar
// words follow the chosen zone; the absolute time (with its zone) is always
// one hover away (`timeEl`).
export function formatRelative(value, now = Date.now()) {
  const d = parseTime(value);
  if (!d) return 'never';
  const s = Math.round((now - d.getTime()) / 1000);
  if (s < -5) return 'in the future';
  if (s < 10) return 'just now';
  if (s < 60) return `${s} s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  const days = calendarDays(d, now);
  if (h < 12 || days === 0) return `${h} h ago`;
  const f = fields(d);
  if (days === 1) return `yesterday ${pad(f.h)}:${pad(f.mi)}`;
  if (days < RELATIVE_DAYS) return `${days} days ago`;
  const sameYear = fields(new Date(now)).y === f.y;
  return `${sameYear ? `${MONTHS[f.mo]} ${f.da}` : `${f.y}-${pad(f.mo + 1)}-${pad(f.da)}`} ${pad(f.h)}:${pad(f.mi)}`;
}

// Calendar day of an instant in the chosen zone ("2026-11-27"), and the
// heading a day-grouped list uses for it: "Today", "Yesterday", then the
// date ("Nov 24", with the year when it is not this year's).
export function dayKey(value) {
  const d = parseTime(value);
  if (!d) return '';
  const f = fields(d);
  return `${f.y}-${pad(f.mo + 1)}-${pad(f.da)}`;
}

export function dayLabel(value, now = Date.now()) {
  const d = parseTime(value);
  if (!d) return 'Unknown day';
  const days = calendarDays(d, now);
  if (days === 0) return 'Today';
  if (days === 1) return 'Yesterday';
  const f = fields(d);
  return fields(new Date(now)).y === f.y ? `${MONTHS[f.mo]} ${f.da}` : `${MONTHS[f.mo]} ${f.da}, ${f.y}`;
}

// One duration style everywhere (session spans, gaps, uptime, lifetimes):
// "850 ms", "4.2 s", "45 s", "3 min", "1.5 h", "2.3 d". Unknown or negative
// is "—"; zero is "0 s".
export function formatDurationMs(value) {
  if (value === null || value === undefined || value === '') return '—';
  const ms = Number(value);
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms === 0) return '0 s';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 10) return `${Math.round(s * 10) / 10} s`;
  if (s < 90) return `${Math.round(s)} s`;
  const m = s / 60;
  if (m < 90) return `${m < 10 ? Math.round(m * 10) / 10 : Math.round(m)} min`;
  const h = m / 60;
  if (h < 48) return `${Math.round(h * 10) / 10} h`;
  return `${Math.round((h / 24) * 10) / 10} d`;
}

// Seconds (uptime, session lifetime) in the same style.
export function formatDuration(totalSeconds) {
  if (totalSeconds === null || totalSeconds === undefined || totalSeconds === '') return '—';
  const n = Number(totalSeconds);
  return Number.isFinite(n) ? formatDurationMs(Math.max(0, n) * 1000) : '—';
}

const integer = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });

export function formatCount(value) {
  const n = Number(value);
  return Number.isFinite(n) ? integer.format(n) : '—';
}

// Compact axis ticks: full under 10,000, then 10K / 1.2M.
export function formatCompact(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '—';
  if (Math.abs(n) < 10000) return integer.format(n);
  if (Math.abs(n) < 1e6) return `${trim(n / 1e3)}K`;
  return `${trim(n / 1e6)}M`;
}

// A measured rate or ratio: one decimal by default, grouped like counts.
export function formatNumber(value, digits = 1) {
  const n = Number(value);
  if (value === null || value === undefined || value === '' || !Number.isFinite(n)) return '—';
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: digits }).format(n);
}

function trim(n) {
  return n >= 100 ? String(Math.round(n)) : String(Math.round(n * 10) / 10);
}

export function formatBytes(value) {
  let n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return i === 0 ? `${n} B` : `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`;
}

// The relative part of a change: "+12%", "−40%", and from ten times the
// previous count on "2,517×" (a "+251,659%" reads as noise, not a number).
export function formatChangeRatio(current, previous) {
  const cur = Number(current) || 0;
  const prev = Number(previous) || 0;
  if (prev <= 0) return '';
  const diff = cur - prev;
  if (cur / prev >= 10) return `${formatCount(Math.round(cur / prev))}×`;
  const pct = Math.round((Math.abs(diff) / prev) * 100);
  return `${diff >= 0 ? '+' : '−'}${pct}%`;
}

// Change versus the previous window. Direction is descriptive only; the UI
// never colors more observations as "worse".
export function formatDelta(current, previous) {
  const cur = Number(current) || 0;
  const prev = Number(previous) || 0;
  const diff = cur - prev;
  if (prev === 0 && cur === 0) return { direction: 'flat', text: 'no change', detail: 'none in either window' };
  if (prev === 0) return { direction: 'up', text: `+${formatCount(diff)}`, detail: 'none in previous window' };
  if (diff === 0) return { direction: 'flat', text: 'no change', detail: 'vs previous window' };
  const sign = diff > 0 ? '+' : '−';
  return {
    direction: diff > 0 ? 'up' : 'down',
    text: `${sign}${formatCount(Math.abs(diff))} (${formatChangeRatio(cur, prev)})`,
    detail: 'vs previous window',
  };
}

export function shortId(id, n = 8) {
  const s = String(id ?? '');
  return s.length > n ? s.slice(0, n) : s;
}

// Truncate by code points (never splitting a surrogate pair) for display.
export function truncate(value, max) {
  const chars = Array.from(String(value ?? ''));
  return chars.length <= max ? chars.join('') : `${chars.slice(0, max - 1).join('')}…`;
}

// <input type="datetime-local"> value (interpreted as UTC) → RFC 3339.
export function localInputToRfc3339(value) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(value ?? '')) return '';
  const withSeconds = value.length === 16 ? `${value}:00` : value;
  const d = new Date(`${withSeconds}Z`);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().replace('.000Z', 'Z');
}

export function rfc3339ToLocalInput(value) {
  const d = parseTime(value);
  if (!d) return '';
  return d.toISOString().slice(0, 19);
}

// Evidence is shown exactly as received, which includes its invisible
// direction controls: an attacker's U+202E (right-to-left override) would
// otherwise make "txt.exe" read as "exe.txt" on screen. Split a string into
// plain runs and visible control markers; the console draws each marker as
// a labelled token instead of letting the browser apply it.
const BIDI_CONTROLS = {
  '؜': 'ALM', '‎': 'LRM', '‏': 'RLM',
  '‪': 'LRE', '‫': 'RLE', '‬': 'PDF', '‭': 'LRO', '‮': 'RLO',
  '⁦': 'LRI', '⁧': 'RLI', '⁨': 'FSI', '⁩': 'PDI',
};
const BIDI_RE = /[؜‎‏‪-‮⁦-⁩]/;

export function bidiRuns(value) {
  const runs = [];
  let text = '';
  for (const ch of String(value ?? '')) {
    if (BIDI_RE.test(ch)) {
      if (text) runs.push({ text });
      text = '';
      runs.push({ control: BIDI_CONTROLS[ch], code: `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` });
    } else {
      text += ch;
    }
  }
  if (text) runs.push({ text });
  return runs;
}

// The text of an event, split by who wrote it: { t: 'text' | 'ev', v }.
// Only an event classified as a correlation signal carries text written by
// one of the console's own rules; every other summary is what a visitor
// sent. A signal can still quote its source or a path, so there anything
// that is not a plain word stays evidence, and so does the source key.
const PLAIN_WORD = /^[("“‘]?[A-Za-z0-9]+(?:[-’'][A-Za-z0-9]+)*[)"”’.,;:]*$/;
export function summaryRuns(ev, max = 0) {
  const full = String(ev?.summary ?? '');
  const text = max > 0 ? truncate(full, max) : full;
  if (ev?.classification !== 'correlation_signal') return text ? [{ t: 'ev', v: text }] : [];
  const source = typeof ev.source === 'string' && ev.source.trim() ? ev.source : '';
  const runs = [];
  const add = (t, v) => {
    const last = runs[runs.length - 1];
    if (!v) return;
    if (last?.t === t) last.v += v; else runs.push({ t, v });
  };
  const words = (part) => {
    for (const w of part.split(/( +)/)) {
      if (/^ *$/.test(w)) add('text', w);
      else add(/^[·…,.;:()]+$/.test(w) || (w.length <= 40 && PLAIN_WORD.test(w.replace(/…$/, ''))) ? 'text' : 'ev', w);
    }
  };
  (source ? text.split(source) : [text]).forEach((part, i) => {
    if (i) add('ev', source);
    words(part);
  });
  return runs;
}
