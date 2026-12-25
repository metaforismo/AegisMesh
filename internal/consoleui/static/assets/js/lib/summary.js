// A summary short enough to paste into a message: the reader's own
// conclusion first, then the facts the console holds, then what it cannot
// know. Plain text, because a chat or a mail may interpret anything else.
// Pure; ui/summary.js shows it.
//
// Facts only. Received text stays out of it: a source is named only when it
// is an IP address, everything else is counted.

import { formatCount, formatMoment } from './format.js';
import { plural, listJoin } from './insight.js';
import { groupClause, digestGroups, tellingClause, visitorEvents } from './visit.js';
import { readCoverage, coveredWhen, isPartial, readVisitors, localWords, sinceText } from './coverage.js';
import { severityLabel, isSeverity } from './taxonomy.js';
import { caseTally, eventCountOf, summaryOf, isOpeningNote } from './workspace.js';

const UNSAFE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;
const line = (v, max) => Array.from(String(v ?? '').replace(UNSAFE, ' ').replace(/\s+/g, ' ').trim()).slice(0, max).join('');
const own = (v) => String(v ?? '').replace(UNSAFE, ' ').replace(/\n{3,}/g, '\n\n').trim().slice(0, 1200);
const isCount = (v) => Number.isInteger(v) && v >= 0;
export const isAddress = (v) => typeof v === 'string' && (/^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[0-9a-f:.]{2,45}$/i.test(v) && v.includes(':')));

// Said in every summary, because it is the first thing the reader asks.
export const REAL_SYSTEMS = 'Nothing on a decoy is real. AegisMesh does not watch other systems, so this does not say whether one of them was reached.';

const WHEN = { '24h': 'In the last 24 hours', '7d': 'In the last 7 days' };

export function digestSummary(d, { conclusion = '', cases = [] } = {}) {
  const out = [];
  if (own(conclusion)) out.push(own(conclusion), '');
  const n = visitorEvents(d);
  const all = readVisitors(d?.visitors);
  const c = readCoverage(d?.window_coverage);
  // Who came is known for longer than what they sent: then it is its own
  // sentence, with its own date.
  const apart = all && isPartial(c);
  const who = all ? all.total : d?.totals?.sources;
  const mine = localWords(all?.local);
  const from = coveredWhen(c, WHEN[d?.window] || WHEN['24h']);
  const head = from[0].toUpperCase() + from.slice(1);
  if (!isCount(n)) out.push(`${head}: the number of events was not reported.`);
  else if (n === 0) out.push(`${head} nobody touched our decoys.`);
  else out.push(`${head} our decoys recorded ${plural(n, 'event')}${isCount(who) && !apart ? ` from ${plural(who, 'address', 'addresses')}${mine ? `, ${mine}` : ''}` : ''}.`);
  if (apart && who) out.push(`${plural(who, 'address', 'addresses')} came ${sinceText(all.period?.from)}${mine ? `, ${mine}` : ''}.`);
  const groups = (digestGroups(d)?.groups || []).filter((g) => g.adds).slice(0, 3);
  for (const g of groups) out.push(`- ${formatCount(g.whole?.visitors ?? g.visitors)} ${line(groupClause(g.code), 120)}${apart ? ` ${g.whole ? sinceText(all.period?.from) : from}` : ''}.`);
  const open = (Array.isArray(cases) ? cases : []).filter((i) => i?.status === 'open' || i?.status === 'monitoring');
  if (open.length) out.push(`Being looked into: ${open.slice(0, 3).map((i) => `“${line(i.title, 90)}”`).join(', ')}${open.length > 3 ? ` and ${formatCount(open.length - 3)} more` : ''}.`);
  else if (d?.open_investigations === 0) out.push('No case is open.');
  out.push(REAL_SYSTEMS);
  if (d?.as_of) out.push(`As of ${formatMoment(d.as_of)}.`);
  return out.join('\n');
}

const STATUS = { open: 'open', monitoring: 'being monitored', closed: 'closed' };

// What the case's rules say happened, at most three clauses, most telling first.
function deeds(ruleIds) {
  const said = [];
  for (const id of ['COR-008', 'HT-001', 'AGT-001', 'EXF-001', 'COR-007', 'MCP-001', ...ruleIds]) {
    if (!ruleIds.includes(id) || (id === 'HT-001' && said.length)) continue;
    const text = tellingClause([id]);
    if (text && !said.includes(text)) said.push(text);
  }
  return said.slice(0, 3).map((t) => t[0].toLowerCase() + t.slice(1));
}

export function caseSummary(inv, { conclusion = '', title = inv?.title, status = inv?.status, priority = inv?.priority, assignee = '' } = {}) {
  const out = [];
  if (own(conclusion)) out.push(own(conclusion), '');
  const s = summaryOf(inv);
  const n = eventCountOf(inv);
  out.push(`Case “${line(title, 160) || 'untitled'}”: ${STATUS[status] || 'open'}, ${line(priority, 20) || 'no'} priority${assignee ? `, with ${line(assignee, 80)}` : ''}.`);
  if (n) {
    const names = [...new Set((Array.isArray(inv?.events) ? inv.events : []).map((e) => e?.source).filter(Boolean))];
    const who = s.sources === 1 && names.length === 1 && isAddress(names[0]) ? ` from ${names[0]}` : s.sources ? ` from ${plural(s.sources, 'address', 'addresses')}` : '';
    const span = s.firstSeen && s.lastSeen ? `, ${formatMoment(s.firstSeen)} to ${formatMoment(s.lastSeen)}` : '';
    // Whoever reads this has not met the word "signal".
    const [what, wrote] = caseTally(inv, { rest: false }).split(' and ');
    const told = [inv?.summary, inv].find((x) => Number.isInteger(x?.visitor_events) && Number.isInteger(x?.tool_signals));
    const unread = told && told.visitor_events + told.tool_signals ? n - told.visitor_events - told.tool_signals : 0;
    out.push(`Evidence: ${what}${who}${span}${wrote ? `, and ${wrote} AegisMesh wrote about ${what === '1 event' ? 'it' : 'them'}` : ''}.${unread > 0 ? ` ${formatCount(unread)} more can no longer be read.` : ''}${isSeverity(s.maxSeverity) ? ` Highest severity: ${severityLabel(s.maxSeverity).toLowerCase()}.` : ''}`);
    const did = deeds(s.ruleIds);
    if (did.length) out.push(`${s.sources === 1 ? 'It' : 'Between them they'} ${listJoin(did)}.`);
  } else out.push('No evidence is attached.');
  out.push(REAL_SYSTEMS);
  return out.join('\n');
}

// The newest note a person wrote. The first note of a case opened from a
// visit or a campaign is the console's own record of how it began.
export function lastConclusion(inv) {
  const notes = (Array.isArray(inv?.notes) ? inv.notes : []).filter((x) => typeof x?.text === 'string' && !isOpeningNote(x.text));
  return notes.length ? own(notes.reduce((a, b) => (Date.parse(b.time) >= Date.parse(a.time) ? b : a)).text) : '';
}
