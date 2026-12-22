// Words for a visit (an attacker session), shared by the field, the sessions
// list and the story. Pure. Readings stay readings: "reads as automated",
// never "is a bot". Source keys and other received text are returned as
// segments of type 'ev' for the UI to render as evidence, never inlined.

import { severityLabel, isSeverity, isDecoyKind, surfacesOf, decoysOf } from './taxonomy.js';
import { formatCount, formatDurationMs, formatChangeRatio, truncate } from './format.js';
import { trackTexture, rankVisits } from './track.js';
import { plural } from './insight.js';

const READINGS = {
  auto: { short: 'Likely automated', phrase: 'Reads as automated' },
  agent: { short: 'Possible AI agent', phrase: 'Reads as a possible AI agent' },
  person: { short: 'Likely a person', phrase: 'Reads as a person' },
  plain: { short: 'No clear reading', phrase: 'No clear reading' },
};

export const readingOf = (s) => ({ key: trackTexture(s), ...READINGS[trackTexture(s)] });

const SURFACE_NAMES = { http: 'HTTP', mcp: 'MCP', ssh: 'SSH', tcp: 'TCP' };
export const surfaceName = (k) => SURFACE_NAMES[k] || String(k ?? '').toUpperCase();
export const surfacesText = (kinds) => {
  const named = (Array.isArray(kinds) ? kinds : []).filter(isDecoyKind).map(surfaceName);
  return named.length ? named.join(', ') : 'no decoy surface';
};

const list = (parts) => (parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`);

// "24 events on HTTP and SSH over 3.2 h"
export function visitFacts(s) {
  const n = Number(s?.event_count) || 0;
  const kinds = surfacesOf(s).map(surfaceName);
  const dur = Number(s?.duration_ms) || 0;
  return `${plural(n, 'event')}${kinds.length ? ` on ${list(kinds)}` : ''}${dur > 0 ? ` over ${formatDurationMs(dur)}` : ''}`;
}

// The same facts in a few words, for rows that already show the shape.
export function visitBrief(s) {
  const kinds = surfacesOf(s);
  const dur = Number(s?.duration_ms) || 0;
  return [plural(Number(s?.event_count) || 0, 'event'), kinds.length > 1 ? `${kinds.length} surfaces` : kinds.map(surfaceName)[0], dur > 0 ? formatDurationMs(dur) : ''].filter(Boolean).join(', ');
}

// The whole visit as one sentence, for assistive technology.
export function visitLabel(s, { from = '', to = '' } = {}) {
  const sev = isSeverity(s?.max_severity) ? `${severityLabel(s.max_severity).toLowerCase()} severity` : 'no finding';
  return `Visit from ${String(s?.source ?? '')}: ${visitFacts(s)}, ${sev}. ${readingOf(s).phrase}.${from ? ` ${from}${to && to !== from ? ` to ${to}` : ''}.` : ''}`;
}

const RULE_REASONS = [
  ['COR-008', 'Used a planted credential on another decoy'],
  ['HT-001', 'Sent a planted credential back'],
  ['AGT-001', 'Followed an instruction planted in a decoy'],
];

// Why this visit is worth a look, most telling reason first, at most `max`.
// Built only from the listed fields; `titles` maps rule ids to the catalog
// titles the overview already carries.
export function visitReasons(s, { titles = {}, max = 2 } = {}) {
  const out = [];
  const rules = Array.isArray(s?.rule_ids) ? s.rule_ids : [];
  // A replay across decoys implies the credential came back: say it once.
  const planted = RULE_REASONS.find(([id]) => rules.includes(id));
  if (planted) out.push(planted[1]);
  if (rules.includes('AGT-001') && planted?.[0] !== 'AGT-001') out.push(RULE_REASONS[2][1]);
  const named = rules.filter((id) => titles[id]?.severity === s?.max_severity && titles[id]?.title);
  if ((s?.max_severity === 'critical' || s?.max_severity === 'high') && named.length) out.push(sentenceCase(titles[named[0]].title));
  if (Number(s?.classification_counts?.canary_invocation) > 0) out.push('Touched a canary');
  if (s?.campaign_id) out.push('Same steps as other sources');
  if (!out.length && isSeverity(s?.max_severity)) out.push(`${severityLabel(s.max_severity)} finding`);
  if (!out.length) out.push(visitFacts(s));
  return [...new Set(out)].slice(0, max);
}

const sentenceCase = (t) => {
  const s = String(t).trim();
  return s ? s[0].toUpperCase() + s.slice(1) : s;
};

// What visitors did, as something several of them can share. Past tense
// reads the same for one visitor and for many.
const SHARED = [
  ['planted-reused', (s) => ruled(s, 'COR-008'), 'used a planted credential on another decoy'],
  ['planted-returned', (s) => ruled(s, 'HT-001'), 'sent a planted credential back'],
  ['instruction', (s) => ruled(s, 'AGT-001'), 'followed an instruction planted in a decoy'],
  ['stuffing', (s) => ruled(s, 'COR-007'), 'tried many different credentials'],
  ['secrets', (s) => ruled(s, 'EXF-001'), 'made requests consistent with collecting credentials'],
];
const SHARED_LATER = [
  ['person', (s) => trackTexture(s) === 'person', 'left irregular pauses, which can mean a person'],
  ['canary', (s) => Number(s?.classification_counts?.canary_invocation) > 0, 'touched a canary'],
];
const ruled = (s, id) => Array.isArray(s?.rule_ids) && s.rule_ids.includes(id);
const shapeOf = (s) => `${surfacesOf(s).join()}|${trackTexture(s)}`;

// What to open first: groups of visitors that did the same thing, most
// telling first, each with a few visits to start from. Counts are distinct
// sources among the listed visits, and a visitor can count in two groups,
// but is shown once. A group nobody new belongs to is left out.
export function lookGroups(sessions, { titles = {}, groups = 5, first = 3, rest = 2 } = {}) {
  const ranked = rankVisits(sessions);
  // Severe rules without words of their own are named by their title.
  const spoken = new Set(['COR-008', 'HT-001', 'AGT-001', 'EXF-001', 'COR-007']);
  const byRule = [];
  for (const s of ranked) {
    if (s.max_severity !== 'critical' && s.max_severity !== 'high') continue;
    for (const id of Array.isArray(s.rule_ids) ? s.rule_ids : []) {
      if (spoken.has(id) || !titles[id]?.title || titles[id].severity !== s.max_severity) continue;
      spoken.add(id);
      byRule.push([`rule-${id}`, (v) => ruled(v, id), `matched the rule “${truncate(titles[id].title, 72)}”`]);
    }
  }
  const out = [];
  const counted = new Set();
  const shown = new Set();
  for (const [key, is, did] of [...SHARED, ...byRule, ...SHARED_LATER]) {
    if (out.length >= groups) break;
    const mine = ranked.filter(is);
    const sources = new Set(mine.map((s) => s.source));
    if (![...sources].some((v) => !counted.has(v))) continue;
    // One visit per visitor: those no earlier group counted come first, and
    // different shapes before more of the same.
    const once = mine.filter((s, i) => !shown.has(s.source) && mine.findIndex((v) => v.source === s.source) === i);
    const fresh = [...once.filter((s) => !counted.has(s.source)), ...once.filter((s) => counted.has(s.source))];
    const shapes = new Set();
    const varied = fresh.filter((s) => !shapes.has(shapeOf(s)) && shapes.add(shapeOf(s)));
    const visits = [...varied, ...fresh.filter((s) => !varied.includes(s))].slice(0, out.length ? rest : first);
    if (!visits.length) continue;
    visits.forEach((s) => shown.add(s.source));
    sources.forEach((v) => counted.add(v));
    out.push({ key, n: sources.size, text: `${plural(sources.size, 'visitor')} ${did}`, visits });
  }
  return out;
}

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
  const { history, oldest } = ov?.index || {};
  if (!history || history === 'complete') return true;
  return Date.parse(oldest) <= Date.parse(ov?.generated_at) - 2 * (SPAN_MS[window] || SPAN_MS['24h']);
}

// The page's title: the answer, from the overview's own totals. Never a
// number the server did not send.
export function fieldAnswer(ov, window) {
  const [when, before] = DAY_WORDS[window] || DAY_WORDS['24h'];
  const cur = ov?.totals?.events;
  if (!isCount(cur)) return { title: 'Event count not reported', kind: 'unknown' };
  if (cur === 0) return { title: ov?.index?.events === 0 ? 'No events recorded yet' : `No events ${when}`, kind: 'empty' };
  const words = comparable(ov, window) ? compareWords(cur, ov?.previous_totals?.events, before) : '';
  return { title: `${plural(cur, 'event')} ${when}${words ? `, ${words}` : ''}`, kind: 'busy' };
}

// The second line, as segments: { t: 'text' | 'num' | 'ev', v } grouped into
// clauses that each carry the route behind them.
export function fieldLead(ov, { since = '' } = {}) {
  const out = [];
  const by = ov?.by_severity || {};
  const top = ['critical', 'high'].find((s) => isCount(by[s]) && by[s] > 0);
  if (top) out.push({ id: 'severity', segments: [{ t: 'num', v: formatCount(by[top]) }, { t: 'text', v: ` ${by[top] === 1 ? 'is' : 'are'} ${top}` }], route: { name: 'events', query: { severity: top, since } } });
  const canary = ov?.totals?.canary_invocation;
  if (isCount(canary) && canary > 0) out.push({ id: 'canary', segments: [{ t: 'num', v: formatCount(canary) }, { t: 'text', v: ` touched a canary` }], route: { name: 'events', query: { classification: 'canary_invocation', since } } });
  const src = (Array.isArray(ov?.top_sources) ? ov.top_sources : []).find((s) => typeof s?.source === 'string' && s.source && Number(s.events) > 0);
  if (src) out.push({ id: 'source', segments: [{ t: 'text', v: 'busiest visitor ' }, { t: 'ev', v: src.source }, { t: 'text', v: ' with ' }, { t: 'num', v: formatCount(src.events) }], route: { name: 'source', params: [src.source] } });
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
  add(d.honeytoken_hits, 'planted credential came back', 'planted credentials came back', { name: 'honeytokens', query: { window } });
  add(d.agent_canary_hits, 'planted instruction followed', 'planted instructions followed', { name: 'honeytokens', query: { window } });
  // "Not seen before" needs a window before that is still held in full.
  const whole = comparable(ov, window);
  const started = !whole ? NaN : (Array.isArray(campaigns?.items) ? campaigns.items : []).filter((c) => since && Date.parse(c?.first_seen) >= Date.parse(since)).length;
  add(started, 'campaign started', 'campaigns started', { name: 'campaigns' });
  if (whole) add(d.new_sources, `source not seen ${before}`, `sources not seen ${before}`, { name: 'sources', query: { window } }, isCount(d.returning_sources) && d.returning_sources > 0 ? `${formatCount(d.returning_sources)} came back` : '');
  if (whole) add(Array.isArray(d.new_techniques) ? d.new_techniques.length : NaN, `technique not seen ${before}`, `techniques not seen ${before}`, { name: 'techniques', query: { window } });
  if (!rows.length) {
    const cur = ov?.totals || {};
    const prev = (comparable(ov, window) && ov?.previous_totals) || {};
    for (const [key, one, many, route] of [
      ['sources', 'source', 'sources', { name: 'sources', query: { window } }],
      ['canary_invocation', 'canary touch', 'canary touches', { name: 'events', query: { classification: 'canary_invocation', since } }],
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
  const what = decoys ? `touched ${d?.sensors_truncated ? 'at least ' : ''}${plural(decoys, 'decoy')}` : `left ${plural(n, 'event')}`;
  return [{ t: 'ev', v: String(d?.source ?? '') }, { t: 'text', v: ` ${what}${dur > 0 ? ` in ${formatDurationMs(dur)}` : ''}` }];
}
