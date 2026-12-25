// Words for a visit (the API calls it a session), shared by the Field, the
// list of visits and the story. Pure. Readings stay readings: "reads as automated",
// never "is a bot". Source keys and other received text are returned as
// segments of type 'ev' for the UI to render as evidence, never inlined.

import { severityLabel, isSeverity, isDecoyKind, surfacesOf, decoysOf } from './taxonomy.js';
import { formatCount, formatDurationMs, formatChangeRatio, truncate } from './format.js';
import { trackTexture, visitParts } from './track.js';
import { plural } from './insight.js';
import { readCoverage, coveredWhen, isPartial, mayCompare, readVisitors, readLocal, readPeriod, localWords, sinceText } from './coverage.js';
import { readMemory, seenSplit, sinceDay, firstTimers, reachesPast } from './memory.js';

const READINGS = {
  auto: { short: 'Likely automated', phrase: 'Reads as automated' },
  agent: { short: 'Possible AI agent', phrase: 'Reads as a possible AI agent' },
  person: { short: 'Likely a person', phrase: 'Reads as a person' },
  plain: { short: 'No clear reading', phrase: 'No clear reading' },
};

// A remembered visit may not have been read at all, which is not the same as
// no clear reading, or have been read by an earlier version of the rules.
export function readingOf(s) {
  const r = { key: trackTexture(s), ...READINGS[trackTexture(s)] };
  // It named more than one kind of client, so one reading covers unlike parts.
  if (s?.actor?.mixed === true) return { ...r, short: `${r.short}, mixed`, phrase: `${r.phrase}, mixed`, mixed: true, whole: r.phrase };
  if (s?.unread) return { ...r, short: 'Not read', phrase: 'Not read' };
  return s?.oldRules ? { ...r, short: `${r.short}, by earlier rules`, phrase: `${r.phrase}, by earlier rules` } : r;
}

const SURFACE_NAMES = { http: 'HTTP', mcp: 'MCP', ssh: 'SSH', tcp: 'TCP' };
export const surfaceName = (k) => SURFACE_NAMES[k] || String(k ?? '').toUpperCase();
export const surfacesText = (kinds) => {
  const named = (Array.isArray(kinds) ? kinds : []).filter(isDecoyKind).map(surfaceName);
  return named.length ? named.join(', ') : 'no decoy';
};

const list = (parts) => (parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`);

// What the visitor did, without what AegisMesh wrote about it: a signal is a
// conclusion drawn from those events, not one more thing that happened. A
// remembered visit only has the two added up, so it says that.
export function visitCounts(s) {
  const all = Number(s?.event_count) || 0;
  const signals = s?.classification_counts ? Number(s.classification_counts.correlation_signal) || 0 : null;
  if (signals !== null) return { events: Math.max(0, all - signals), signals };
  return { events: all, signals: null, mixed: (Array.isArray(s?.rule_ids) ? s.rule_ids : []).some((r) => /^COR-/.test(r)) };
}
const eventsText = (s) => {
  const c = visitCounts(s);
  return c.mixed ? `${formatCount(c.events)} events and signals` : plural(c.events, 'event');
};

// "11 events on HTTP, MCP and 5 signals AegisMesh wrote about them"
export function visitCountsText(s, surfaces) {
  const c = visitCounts(s);
  return `${eventsText(s)} on ${surfaces}${c.signals ? `, and ${plural(c.signals, 'signal')} AegisMesh wrote about ${c.events === 1 ? 'it' : 'them'}` : ''}`;
}

// Which planted things a visit gave back: ids from the configuration, never
// the values. Null from a server that does not say.
const PLANTED = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const ids = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && PLANTED.test(x)) : []);
export const plantedIds = (s) => ({ credentials: ids(s?.planted_credential_ids), instructions: ids(s?.planted_instruction_ids), all: ids(s?.planted_ids) });

// "24 events on HTTP and SSH over 3.2 h"
export function visitFacts(s) {
  const kinds = surfacesOf(s).map(surfaceName);
  const dur = Number(s?.duration_ms) || 0;
  return `${eventsText(s)}${kinds.length ? ` on ${list(kinds)}` : ''}${dur > 0 ? ` over ${formatDurationMs(dur)}` : ''}`;
}

// The same facts in a few words, for rows that already show the shape.
export function visitBrief(s) {
  const kinds = surfacesOf(s);
  const dur = Number(s?.duration_ms) || 0;
  return [eventsText(s), kinds.length > 1 ? `${kinds.length} protocols` : kinds.map(surfaceName)[0], dur > 0 ? formatDurationMs(dur) : ''].filter(Boolean).join(', ');
}

// The whole visit as one sentence, for assistive technology.
export function visitLabel(s, { from = '', to = '' } = {}) {
  const sev = isSeverity(s?.max_severity) ? `${severityLabel(s.max_severity).toLowerCase()} severity` : 'no finding';
  return `Visit from ${String(s?.source ?? '')}: ${visitFacts(s)}, ${sev}. ${readingOf(s).phrase}.${from ? ` ${from}${to && to !== from ? ` to ${to}` : ''}.` : ''}`;
}

// What the most telling rules saw, as a past-tense clause. Used wherever a
// step, an event or a visit has to say why it stands out: the request line
// alone ("GET /v1/models → 200") looks like any other.
const RULE_SAYS = Object.freeze({
  'COR-008': 'used a planted credential on another decoy',
  'HT-001': 'sent a planted credential back',
  'AGT-001': 'followed a planted instruction',
  'PI-001': 'sent text that tries to override an agent’s instructions',
  'PI-002': 'sent hidden characters',
  'EXF-001': 'asked for credentials or environment values',
  'COR-007': 'tried many different credentials',
  'MCP-001': 'read a planted credential',
  'MCP-003': 'asked a tool to write or run something',
  'LLM-003': 'tried to change a model or a key',
  'DRP-001': 'sent a download-and-run command',
});
const upper = (t) => { const s = String(t).trim(); return s ? s[0].toUpperCase() + s.slice(1) : s; };

// The one clause that says why an event is severe, or ''. The rule whose own
// severity is the event's wins; `titles` maps ids to the rules catalogue for
// the ones without words here.
export function tellingClause(ruleIds, { severity = '', titles = {} } = {}) {
  const ids = Array.isArray(ruleIds) ? ruleIds : [];
  const known = Object.keys(RULE_SAYS).filter((id) => ids.includes(id));
  if (severity) {
    const top = ids.find((id) => titles[id]?.severity === severity);
    if (top) return RULE_SAYS[top] ? upper(RULE_SAYS[top]) : upper(titles[top].title || '');
  }
  return known.length ? upper(RULE_SAYS[known[0]]) : '';
}

// ---- What visitors did ------------------------------------------------------------

// The server groups the visits of a window by what they did and counts each
// group over all of them (contract r11, GET /visit-groups and the digest's
// `visit_groups`). The console only gives the groups words: it never counts
// a page of visits itself. Past tense reads the same for one and for many.
const GROUP_SAYS = Object.freeze({
  planted_credential_reused: 'used a planted credential on another decoy',
  planted_credential_returned: 'sent a planted credential back',
  planted_instruction_followed: 'followed a planted instruction',
  many_credentials_tried: 'tried many different credentials',
  credential_collection: 'asked for credentials or environment values',
  reads_as_person: 'left irregular pauses, which can mean a person',
  canary_touched: 'called a decoy tool',
});
const GROUP_CODE = /^([a-z][a-z_]{2,48}|rule:[A-Za-z0-9_.-]{1,64})$/;
export const isGroupCode = (v) => typeof v === 'string' && GROUP_CODE.test(v);
export const GROUP_CODES = Object.freeze(Object.keys(GROUP_SAYS));

export function groupClause(code, label = '') {
  if (Object.hasOwn(GROUP_SAYS, code)) return GROUP_SAYS[code];
  const rule = /^rule:(.+)$/.exec(code)?.[1] || '';
  if (RULE_SAYS[rule]) return RULE_SAYS[rule];
  return rule ? `matched the rule “${truncate(label || rule, 72)}”` : `are in “${truncate(label || code, 72)}”`;
}

const natural = (v) => (Number.isInteger(v) && v >= 0 ? v : null);

// The same count over the whole window, from the memory of visitors; null
// where the memory cannot tell who did it.
const readWhole = (w) => (w && typeof w === 'object' && natural(w.visitors) !== null ? { visitors: w.visitors, visits: natural(w.visits), undecided: natural(w.undecided) || 0 } : null);

// The grouping as the screens use it, or null when the server has none. A
// group that adds no visitor to the ones before it is kept but marked, so a
// list can leave it out and a filter can still offer it.
export function readGroups(raw, memory = null) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.groups)) return null;
  const mem = readMemory(memory || raw.visitor_memory);
  const groups = raw.groups.filter((g) => g && isGroupCode(g.code) && natural(g.visitors) !== null).map((g) => ({
    code: g.code, visitors: g.visitors, visits: natural(g.visits), adds: natural(g.new_visitors) !== 0,
    clause: groupClause(g.code, typeof g.label === 'string' ? g.label : ''),
    text: `${plural(readWhole(g.whole_window)?.visitors ?? g.visitors, 'visitor')} ${groupClause(g.code, typeof g.label === 'string' ? g.label : '')}`,
    whole: readWhole(g.whole_window), local: readLocal(g.local),
    lastSeen: typeof g.last_seen === 'string' ? g.last_seen : '', seen: seenSplit(g.seen, mem),
    examples: (Array.isArray(g.examples) ? g.examples : []).filter((s) => s && typeof s.source === 'string'),
  }));
  return { groups, visitors: natural(raw.visitors), visits: natural(raw.visits), withheld: raw.examples_withheld === true, coverage: readCoverage(raw.window_coverage), memory: mem, seen: seenSplit(raw.seen, mem),
    cases: raw.cases ?? null, whole: readWhole(raw.whole_window), local: readLocal(raw.local), period: readPeriod(raw.window_visitors?.period) };
}

// The digest keeps what its groups cover beside them, not in them. Without it
// a first visit would be counted where the memory begins with the window.
export const digestGroups = (d) => readGroups(d?.visit_groups && { window_visitors: d.visitors, window_coverage: d.window_coverage, ...d.visit_groups }, d?.visitor_memory);

// What stands under a group's count: from when it counts, how many of them
// can still be opened, and who they were as far as that is known.
export function groupFacts(g, all, now = Date.now()) {
  const cut = isPartial(all?.coverage);
  const parts = [
    cut ? (g.whole ? sinceText(all.period?.from, now) : `only ${coveredWhen(all.coverage, '')}`) : '',
    g.whole && g.whole.visitors > g.visitors ? `${formatCount(g.visitors)} can still be opened` : '',
    firstTimers(g.seen, all?.memory, now, all?.period?.since),
    localWords(g.local),
    g.whole?.undecided ? `${formatCount(g.whole.undecided)} more could not be judged` : '',
  ].filter(Boolean);
  return parts.length ? upper(parts.join(', ')) : '';
}

// Where to begin when something came back that only a decoy could have given
// away, or when somebody was after credentials. It says what to do next, not
// what happened: whether anything real was reached is not known here.
const BEGIN = Object.freeze({
  planted_credential_reused: 'A planted credential exists only inside a decoy, so whoever used one had read it. Look for their addresses in your own sign-in and proxy logs.',
  planted_credential_returned: 'A planted credential exists only inside a decoy, so whoever sent one back had read it. Look for their addresses in your own sign-in and proxy logs.',
  planted_instruction_followed: 'They read text planted in a decoy and did what it said. Look for their addresses in your own proxy and API logs.',
  many_credentials_tried: 'They were guessing credentials. Look for their addresses in your own sign-in logs.',
  credential_collection: 'They asked for credentials. Look for their addresses in your own sign-in and proxy logs.',
});
export const whereToBegin = (code) => (Object.hasOwn(BEGIN, code) ? BEGIN[code] : '');

// How many visitors a group has, or null when it is not in the answer (which
// means none: the server leaves empty groups out).
export const groupCount = (g, code) => g?.groups.find((x) => x.code === code)?.visitors ?? null;

// "All 448 visits drawn." or how many of which severity found room. With
// only part of the visits listed, the shares by severity are not known.
export function tallyText(tally, { total }) {
  const drawn = tally.reduce((n, g) => n + g.drawn, 0);
  const listed = tally.reduce((n, g) => n + g.of, 0);
  if (drawn === total) return `All ${formatCount(total)} visits drawn.`;
  const head = `${formatCount(drawn)} of ${formatCount(total)} visits drawn`;
  if (listed < total) return `${head}, from the newest ${formatCount(listed)}.`;
  const part = (g) => `${g.drawn === g.of ? `all ${formatCount(g.of)}` : `${formatCount(g.drawn)} of ${formatCount(g.of)}`} ${g.key === 'other' ? 'others' : g.key}`;
  return `${head}: ${list(tally.map(part))}.`;
}

// ---- The field's headline ---------------------------------------------------------

const DAY_WORDS = { '1h': ['in the last hour', 'the hour before'], '24h': ['in the last 24 hours', 'the day before'], '7d': ['in the last 7 days', 'the week before'] };
const isCount = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0;

// How a count compares, in words an operator would say out loud.
export function compareWords(cur, prev, before) {
  if (!isCount(cur) || !isCount(prev)) return '';
  if (prev === 0) return cur === 0 ? '' : `none ${before}`;
  const r = cur / prev;
  if (cur === prev) return `the same as ${before}`;
  if (r >= 10) return `${formatCount(Math.round(r))} times ${before}`;
  if (r >= 2.9) return `about ${['three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'][Math.round(r) - 3]} times ${before}`;
  if (r >= 2.1) return `more than twice ${before}`;
  if (r >= 1.9) return `twice ${before}`;
  if (r >= 0.95 && r <= 1.05) return `about the same as ${before}`;
  if (r <= 0.55 && r >= 0.45) return `half ${before}`;
  return `${formatChangeRatio(cur, prev)} on ${before}`;
}

// Whether the index reaches back over the whole window before this one. A
// truncated index has lost the start of it, and any comparison would make
// now look busier than it was.
const SPAN_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
export function comparable(ov, window) {
  if (ov?.previous_window_coverage) return mayCompare(ov.previous_window_coverage);
  const { history, oldest } = ov?.index || {};
  if (!history || history === 'complete') return true;
  return Date.parse(oldest) <= Date.parse(ov?.generated_at) - 2 * (SPAN_MS[window] || SPAN_MS['24h']);
}

// What visitors did, without the signals the correlation rules wrote about
// it. The two are added up only by an older server.
export const visitorEvents = (ov) => (isCount(ov?.visitor_events) ? ov.visitor_events : ov?.totals?.events);
export const previousVisitorEvents = (ov) => (isCount(ov?.previous_visitor_events) ? ov.previous_visitor_events : ov?.previous_totals?.events);

// The page's title: the answer, from the overview's own totals. Never a
// number the server did not send.
export function fieldAnswer(ov, window) {
  const [when, before] = DAY_WORDS[window] || DAY_WORDS['24h'];
  const cur = visitorEvents(ov);
  if (!isCount(cur)) return { title: 'Event count not reported', kind: 'unknown' };
  if (cur === 0) return { title: ov?.index?.events === 0 ? 'No events recorded yet' : `No events ${when}`, kind: 'empty' };
  // A window that cannot be read from its start is named by where it does
  // start: "in the last 7 days" would describe two of them.
  const c = readCoverage(ov?.window_coverage);
  const words = !isPartial(c) && comparable(ov, window) ? compareWords(cur, previousVisitorEvents(ov), before) : '';
  return { title: `${plural(cur, 'event')} ${coveredWhen(c, when)}${words ? `, ${words}` : ''}`, kind: 'busy' };
}

// The second line, as segments: { t: 'text' | 'num' | 'ev', v } grouped into
// clauses that each carry the route behind them.
export function fieldLead(ov, { since = '', window = '' } = {}) {
  const out = [];
  // Visitors are known for the whole window, events only as far back as they
  // can be read. When the two differ, each says from when it counts.
  const cover = readCoverage(ov?.window_coverage);
  const cut = isPartial(cover);
  const all = readVisitors(ov?.visitors);
  const who = all ? all.total : ov?.totals?.sources;
  const mine = localWords(all?.local);
  if (isCount(who) && who > 0) out.push({ id: 'visitors', segments: [{ t: 'num', v: formatCount(who) }, { t: 'text', v: `${who === 1 ? ' visitor' : ' visitors'}${all && cut ? ` ${sinceText(all.period?.from)}` : ''}${mine ? `, ${mine}` : ''}` }], route: { name: 'sources', query: { window } } });
  const by = ov?.by_severity || {};
  // Signals carry a severity too: counted in, and told apart.
  const wrote = ov?.signals_by_severity || {};
  const top = ['critical', 'high'].find((s) => isCount(by[s]) && by[s] > 0);
  if (top) out.push({ id: 'severity', segments: [{ t: 'num', v: formatCount(by[top]) }, { t: 'text', v: ` ${top} ${by[top] === 1 ? 'event' : 'events'}${isCount(wrote[top]) && wrote[top] > 0 ? `, ${formatCount(wrote[top])} of them signals` : ''}` }], route: { name: 'events', query: { severity: top, since } } });
  const tools = ov?.totals?.canary_invocation;
  if (isCount(tools) && tools > 0) out.push({ id: 'canary', segments: [{ t: 'num', v: formatCount(tools) }, { t: 'text', v: ` decoy tool ${tools === 1 ? 'call' : 'calls'}` }], route: { name: 'events', query: { classification: 'canary_invocation', since } } });
  const last = out.at(-1);
  if (cut && all && last && last.id !== 'visitors') last.segments.push({ t: 'text', v: ` ${coveredWhen(cover, '')}` });
  return out;
}

// What is different from the window before: rows with a number, words and
// the page that shows them. From the digest and the campaigns when the
// server has them, otherwise from the overview alone.
export function whatChanged({ ov, digest = null, campaigns = null, window, since = '' }) {
  const rows = [];
  const before = (DAY_WORDS[window] || DAY_WORDS['24h'])[1];
  const add = (n, one, many, route, note = '') => { if (isCount(n) && n > 0) rows.push({ n, text: n === 1 ? one : many, route, note }); };
  const d = digest && typeof digest === 'object' ? digest : {};
  add(d.honeytoken_hits, 'event sent a planted credential back', 'events sent a planted credential back', { name: 'honeytokens', query: { window } });
  add(d.agent_canary_hits, 'event followed a planted instruction', 'events followed a planted instruction', { name: 'honeytokens', query: { window } });
  // "Not seen before" needs a window before that is still held in full.
  const whole = comparable(ov, window);
  // A campaign starts when a second address takes the same steps. The memory
  // knows that moment; the sample alone would call an old one new.
  const mem = readMemory(ov?.visitor_memory);
  const reach = mem?.since && Date.parse(mem.since) <= Date.parse(since);
  const startOf = (c) => (c?.before_sample === true ? NaN : Date.parse(c?.memory?.shared_since || c?.first_seen));
  const started = !whole && !reach ? NaN : (Array.isArray(campaigns?.items) ? campaigns.items : []).filter((c) => since && startOf(c) >= Date.parse(since)).length;
  add(started, 'campaign started', 'campaigns started', { name: 'campaigns' });
  const split = seenSplit(ov?.sources_seen, mem);
  if (split?.known && reachesPast(mem, since)) add(split.first, `visitor came for the first time since ${sinceDay(mem.since)}`, `visitors came for the first time since ${sinceDay(mem.since)}`, { name: 'sources', query: { window, seen: 'first_time' } }, split.before ? `${formatCount(split.before)} had been here before` : '');
  else if (whole) add(d.new_sources, `source not seen ${before}`, `sources not seen ${before}`, { name: 'sources', query: { window } }, isCount(d.returning_sources) && d.returning_sources > 0 ? `${formatCount(d.returning_sources)} came back` : '');
  if (whole) add(Array.isArray(d.new_techniques) ? d.new_techniques.length : NaN, `technique not seen ${before}`, `techniques not seen ${before}`, { name: 'techniques', query: { window } });
  if (!rows.length) {
    const cur = ov?.totals || {};
    const prev = (comparable(ov, window) && ov?.previous_totals) || {};
    for (const [key, one, many, route] of [
      ['sources', 'source', 'sources', { name: 'sources', query: { window } }],
      ['canary_invocation', 'decoy tool call', 'decoy tool calls', { name: 'events', query: { classification: 'canary_invocation', since } }],
      ['correlation_signal', 'correlation signal', 'correlation signals', { name: 'events', query: { classification: 'correlation_signal', since } }],
    ]) add(cur[key], one, many, route, isCount(prev[key]) ? `${formatCount(prev[key])} ${before}` : '');
  }
  return rows;
}

// The story's title, as segments: the source, then what it did.
export function storyAnswer(d) {
  const kinds = new Set(Array.isArray(d?.timeline) ? d.timeline.filter((e) => e?.classification !== 'correlation_signal' && e?.sensor).map((e) => e.sensor) : []);
  const decoys = d?.timeline_truncated || !kinds.size ? decoysOf(d).length : kinds.size;
  const n = Number(d?.event_count) || 0;
  const dur = Number(d?.duration_ms) || 0;
  const clients = new Set((visitParts(d)?.parts || []).map((p) => p.client)).size;
  const what = decoys ? `touched ${d?.sensors_truncated ? 'at least ' : ''}${plural(decoys, 'decoy')}` : `left ${plural(n, 'event')}`;
  return [{ t: 'ev', v: String(d?.source ?? '') }, { t: 'text', v: ` ${what}${dur > 0 ? ` in ${formatDurationMs(dur).replace(' ', '\u00a0')}` : ''}${clients > 1 ? `, as ${clients} kinds of client` : ''}` }];
}
