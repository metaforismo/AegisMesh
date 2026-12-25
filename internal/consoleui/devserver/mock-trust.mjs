// What a second operator can act on, in the mock (contract r12): one number
// of visitors per window, whose address it is, what a download would hold,
// what members of a campaign share, the server's words in the audit trail,
// what deleting a case would destroy, and a case's visit and next steps.
// Shapes follow docs/architecture/console-api.md. Synthetic data only.

import { visitorOf } from './mock-memory.mjs';

const SEV = ['info', 'low', 'medium', 'high', 'critical'];
const ms = (t) => Date.parse(t);
const iso = (n) => new Date(n).toISOString();
const worse = (a, b) => (SEV.indexOf(b) > SEV.indexOf(a) ? b : a);

// ---- Whose address -----------------------------------------------------------------

export function localityOf(source) {
  const s = String(source || '');
  if (/^127\.|^::1$/.test(s)) return 'this_machine';
  if (/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^f[cd][0-9a-f]{2}:/i.test(s)) return 'private';
  return /^[0-9.]+$|:/.test(s) ? 'internet' : 'unknown';
}
export function localOf(sources) {
  const kinds = [...sources].map(localityOf);
  const machine = kinds.filter((k) => k === 'this_machine').length;
  const other = kinds.filter((k) => k === 'private').length;
  const parts = [machine ? `${machine} from this machine itself` : '', other ? `${other} from private or reserved addresses` : ''].filter(Boolean);
  return { this_machine: machine, other, note: parts.length ? `The visitors include ${parts.join(' and ')}. That can be a test or a health check, or something inside that should not be there. Address files for blocking leave them out.` : '' };
}
// Every visit and source says whose address it has.
export function withLocality(v) {
  if (Array.isArray(v)) return v.map(withLocality);
  if (!v || typeof v !== 'object') return v;
  const out = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, withLocality(x)]));
  if (typeof v.source === 'string' && typeof v.first_seen === 'string' && !('seen' in v && 'earlier_visits' in v)) out.locality = localityOf(v.source);
  return out;
}

// ---- One number of visitors ------------------------------------------------------------

const LATE = (at) => `Events before ${at.replace(/\.\d+Z$/, 'Z')} may be missing: only the newest events that fit in 64 MiB are kept at hand; older ones are still in the stored files.`;
// The time a figure of events stands for.
export function periodOf(cover) {
  const complete = cover.status === 'full';
  const from = complete || !cover.oldest_readable ? cover.since : iso(Math.max(ms(cover.since), ms(cover.oldest_readable)));
  return { since: cover.since, until: cover.until, covers_since: from, complete, limited_by: complete ? '' : cover.limited_by, note: complete ? '' : LATE(from) };
}

// Everybody who came in the window: `list` are the sources with events at
// hand, the memory knows the others.
export function windowVisitors({ memory, list, since, until }) {
  const by = new Map(list.map((s) => [s.source, s.max_severity || '']));
  let gone = 0;
  for (const m of memory.by.values()) if (!by.has(m.source) && ms(m.last_seen) >= since) { by.set(m.source, m.max_severity || ''); gone++; }
  const complete = memory.status.state !== 'off' && ms(memory.status.complete_since) <= since;
  const from = complete || memory.status.state === 'off' ? iso(since) : iso(Math.max(since, ms(memory.status.complete_since)));
  return {
    total: by.size, by_severity: Object.fromEntries([...SEV, 'none'].map((k) => [k, [...by.values()].filter((v) => (v || 'none') === k).length])), only_remembered: gone, local: localOf(by.keys()),
    period: { since: iso(since), until: iso(until), covers_since: from, complete, limited_by: complete ? '' : 'evictions', note: complete ? '' : `Visitors before ${from.replace(/\.\d+Z$/, 'Z')} may be missing.` },
  };
}

// A group over the whole window, from the remembered visits: null where a
// summary cannot tell (a decoy tool call leaves no rule).
const matchVisit = (code, rule) => (rule ? (v) => v.rule_ids.includes(rule) : code === 'reads_as_person' ? (v) => (v.reading ? v.reading.assessment === 'likely_human' : null) : null);
export function wholeWindow({ memory, code, rule, since }) {
  const is = matchVisit(code, rule);
  if (!is) return null;
  const who = new Set();
  const maybe = new Set();
  let visits = 0;
  for (const m of memory.by.values()) for (const v of m._visits) {
    if (ms(v.last_seen) < since) continue;
    const hit = is(v);
    if (hit) { who.add(m.source); visits++; } else if (hit === null) maybe.add(m.source);
  }
  return { visitors: who.size, visits, undecided: [...maybe].filter((s) => !who.has(s)).length };
}

export function trustedGroups(body, { memory, sessions, since, until, list, partial }) {
  const of = (g) => new Set(sessions.filter((s) => (g.rule_id ? s.rule_ids.includes(g.rule_id) : g.code === 'reads_as_person' ? s.actor?.assessment === 'likely_human' : (s.classification_counts?.canary_invocation || 0) > 0)).map((s) => s.source));
  const visits = [...memory.by.values()].flatMap((m) => m._visits.filter((v) => ms(v.last_seen) >= since));
  return {
    ...body, local: localOf(new Set(sessions.map((s) => s.source))), window_visitors: windowVisitors({ memory, list, since, until }),
    whole_window: partial ? { visitors: windowVisitors({ memory, list, since, until }).total, visits: visits.length, undecided: 0 } : null,
    groups: body.groups.map((g) => ({ ...g, local: localOf(of(g)), whole_window: partial ? wholeWindow({ memory, code: g.code, rule: g.rule_id, since }) : null })),
  };
}

// ---- A visit and a campaign ----------------------------------------------------------------

// Which planted thing came back, by its id and never its value.
export const plantedIds = (e) => (e.classification === 'correlation_signal' ? [] : [...(e.rule_ids.includes('HT-001') ? ['planted-key'] : []), ...(e.rule_ids.includes('AGT-001') ? ['diagnostic-echo'] : [])]);
export function clientFamilies(session) {
  const kinds = session.sensor_kinds || [];
  return [...(kinds.includes('mcp') ? ['openai_sdk'] : []), ...(session.actor?.assessment === 'likely_automated' || kinds.length > 1 ? ['http_library'] : [])];
}
export function trustedVisit(detail, session) {
  const of = (id) => [...new Set(session._events.flatMap((e) => plantedIds(e).filter((x) => x === id)))];
  const by = new Map(session._events.map((e) => [e.id, plantedIds(e)]));
  return {
    ...detail, planted_credential_ids: of('planted-key'), planted_instruction_ids: of('diagnostic-echo'), client_families: clientFamilies(detail),
    timeline: detail.timeline.map((e) => (by.get(e.event_id)?.length ? { ...e, planted_ids: by.get(e.event_id) } : e)),
  };
}

const count = (sessions, of) => {
  const by = new Map();
  for (const s of sessions) for (const v of new Set(of(s))) { if (!by.has(v)) by.set(v, []); by.get(v).push(s); }
  return [...by].map(([value, list]) => ({ value, sessions: list.length, sources: new Set(list.map((s) => s.source)).size })).sort((a, b) => b.sessions - a.sessions || (a.value < b.value ? -1 : 1));
};
export function trustedCampaign(detail) {
  const sessions = detail.sessions.map((s) => ({ ...s, client_families: clientFamilies(s), steps_beyond: null }));
  return {
    ...detail, sessions, client_families: [...new Set(sessions.flatMap((s) => s.client_families))].sort(),
    shared: { rule_ids: count(sessions, (s) => s.rule_ids), client_families: count(sessions, (s) => s.client_families), sensor_kinds: count(sessions, (s) => s.sensor_kinds), stages: detail.stages.map((value) => ({ value, sessions: detail.session_count, sources: detail.source_count })) },
    steps: detail.steps.map((st) => ({ ...st, occurrence: 1, sessions_unknown: 0, rules: [] })),
  };
}

// ---- Cases ------------------------------------------------------------------------------------

// Address → its open cases, for the addresses of one answer.
export function casesBy({ investigations, sources, sourceOf }) {
  const want = new Set(sources);
  const out = {};
  for (const i of investigations) {
    if (i.status === 'closed' || i.archived_at) continue;
    const n = new Map();
    for (const id of i.event_ids) { const s = sourceOf(id); if (s && want.has(s)) n.set(s, (n.get(s) || 0) + 1); }
    for (const [s, events] of n) (out[s] ||= []).push({ id: i.id, title: i.title, status: i.status, events });
  }
  return out;
}

const LOGS = 'Search your own firewall, VPN, sign-in and cloud logs for the addresses in this case, from the day before the first event until now. AegisMesh only sees its decoys, so it cannot tell whether a real system was reached.';
const NOTE = 'Write down in a note what you found, then close the case or keep watching.';
export function nextStepsOf(ruleIds, guidance) {
  const told = new Set();
  const rules = ruleIds.map((id) => ({ rule_id: id, text: guidance(id) })).filter((x) => x.text && !told.has(x.text) && told.add(x.text)).slice(0, 3);
  return [{ rule_id: null, text: LOGS }, ...rules, { rule_id: null, text: NOTE }];
}

// The visit a case is about: none for a campaign or for several addresses.
export function caseVisit({ inv, events, memory, sessionAt, actor }) {
  const sources = new Set(events.map((e) => e.source).filter(Boolean));
  if (inv.origin?.kind === 'campaign' || sources.size !== 1) return null;
  const source = [...sources][0];
  const s = sessionAt(source, events);
  const base = s ? { id: s.id, first_seen: s.first_seen, last_seen: s.last_seen, event_count: s.event_count, max_severity: s.max_severity } : null;
  if (!base) return null;
  const a = actor(s);
  return { ...base, source, reading: a ? { assessment: a.assessment, summary: a.summary, basis: a.basis } : null, figures_from: 'index', visitor: visitorOf(memory, source, s.first_seen) };
}

// What deleting a case for good would destroy. `stored`: another lasting copy
// exists; `sure`: the search for one could be finished.
export function deletionOf(inv, { stored, sure = () => true }) {
  const kept = Object.keys(inv.kept);
  const only = kept.filter((id) => sure(id) && (!stored(id) || inv.kept[id].altered));
  const unsure = kept.filter((id) => !sure(id));
  const n = (k, one = 'event') => `${k} ${one}${k === 1 ? '' : 's'}`;
  const else_ = kept.length - only.length - unsure.length;
  const note = [
    only.length ? `This case has the only copy left of ${n(only.length)}. Deleting the case destroys ${only.length === 1 ? 'it' : 'them'} for good.` : '',
    unsure.length ? `For ${n(unsure.length)} it could not be confirmed that another copy exists. Treat this one as the only copy.` : '',
    else_ ? `An identical copy of ${n(else_)} was found in the stored evidence or in another case. Copies in the stored evidence last until retention removes them.` : '',
  ].filter(Boolean).join(' ');
  return { id: inv.id, as_of: iso(Date.now()), archived: Boolean(inv.archived_at), notes: inv.notes.length, events: inv.event_ids.length, kept_events: kept.length, also_elsewhere: else_, only_here: only.length, unconfirmed: unsure.length, only_here_ids: only, unconfirmed_ids: unsure, note };
}

// ---- The audit trail in words ------------------------------------------------------------------

const LABELS = {
  'account.create': 'Created an account', 'account.update': 'Changed an account', 'audit.export': 'Downloaded the audit trail', 'audit.read': 'Read the audit trail', 'audit.verify': 'Checked the audit trail for changes',
  'authz.denied': 'Was refused, because the role does not allow it', 'event.read': 'Opened an event', 'export.events': 'Downloaded events', 'export.indicators': 'Downloaded an address list',
  'fleet.node.enroll': 'Enrolled a node', 'fleet.node.rejected': 'Refused a node that tried to connect', 'fleet.node.revoke': 'Revoked a node', 'fleet.token.create': 'Created an enrolment token for a node', 'fleet.token.delete': 'Deleted an enrolment token',
  'investigation.archive': 'Archived a case', 'investigation.assign': 'Changed who a case is assigned to', 'investigation.attach': 'Attached an event to a case', 'investigation.create': 'Opened a case', 'investigation.delete': 'Deleted a case for good',
  'investigation.detach': 'Removed an event from a case', 'investigation.note': 'Added a note to a case', 'investigation.report': 'Downloaded a case report', 'investigation.restore': 'Restored a case from the archive', 'investigation.update': 'Changed a case',
  'key.create': 'Created an API key', 'key.revoke': 'Revoked an API key', 'notification.preferences': 'Changed inbox settings', 'notification.read': 'Marked notices as read', 'posture.accept': 'Accepted a risk found by the configuration checks', 'posture.unaccept': 'Withdrew the acceptance of a risk',
  'preferences.update': 'Changed personal settings', 'role.create': 'Created a role', 'role.delete': 'Deleted a role', 'role.update': 'Changed a role', 'session.login': 'Signed in', 'session.login_failed': 'Failed to sign in', 'session.logout': 'Signed out',
  'session.oidc_denied': 'Was refused at single sign-on', 'session.oidc_login': 'Signed in with single sign-on', 'session.report': 'Downloaded a visit report', 'session.revoke': 'Ended a console session', 'session.tenant_switch': 'Switched to another tenant',
  'settings.revert': 'Set a setting back to the configuration file', 'settings.update': 'Changed a setting',
};
const VERBS = { Accepted: 'accept', Added: 'add', Archived: 'archive', Attached: 'attach', Changed: 'change', Checked: 'check', Created: 'create', Deleted: 'delete', Downloaded: 'download', Ended: 'end', Enrolled: 'enroll', Marked: 'mark', Opened: 'open', Read: 'read', Removed: 'remove', Restored: 'restore', Revoked: 'revoke', Set: 'set', Signed: 'sign', Switched: 'switch', Withdrew: 'withdraw' };
export function auditLabel(action, outcome) {
  const said = LABELS[action] || '';
  const [first, ...rest] = said.split(' ');
  return outcome === 'ok' || !VERBS[first] ? said : `Tried without success to ${VERBS[first]} ${rest.join(' ')}`;
}
const minute = (t) => (Number.isFinite(ms(t)) ? new Date(ms(t)).toISOString().replace(/:\d\d\.\d+Z$/, 'Z') : '');
// Origin, dates, status, priority and severity: never the title or an address.
export function deletedDetail(inv, events, apart = false) {
  const at = events.map((e) => ms(e.time));
  const top = events.reduce((m, e) => worse(m, e.severity || ''), '');
  const kept = Object.keys(inv.kept).length;
  return [`events=${inv.event_ids.length}`, apart ? `signals=${events.filter((e) => e.classification === 'correlation_signal').length}` : '', `kept_events=${kept}`, `kept_bytes=${kept * 640}`, `notes=${inv.notes.length}`, inv.origin ? `origin=${inv.origin.kind}:${inv.origin.id}` : '', `created=${minute(inv.created_at)}`, `status=${inv.status}`, `priority=${inv.priority}`,
    top ? `severity=${top}` : '', at.length ? `first_event=${minute(Math.min(...at))}` : '', at.length ? `last_event=${minute(Math.max(...at))}` : ''].filter(Boolean).join(' ');
}

// ---- What a download would hold ------------------------------------------------------------------

export const LIMITS = { events_per_file: 16384, bytes_per_file: 64 * 1024 * 1024, at_once: 3 };
const PER_EVENT = { cef: 420, 'syslog-rfc5424': 260, 'otlp-json': 540, ecs: 1855 };
const PER_ADDRESS = { txt: 16, csv: 230, stix: 5000 };
export function exportPlan({ scope, events, addresses, merged = 0, notAddress = 0, reasons = {}, fromMemory = 0, undecided = 0, period, addressPeriod = period }) {
  const signals = events.filter((e) => e.classification === 'correlation_signal').length;
  const file = (format, bytes, many = false) => { const fits = !many && bytes <= LIMITS.bytes_per_file; return { format, bytes, fits, reason: fits ? '' : 'too_large' }; };
  const left = Object.values(reasons).reduce((a, b) => a + b, 0);
  return {
    scope, as_of: iso(Date.now()), limits: LIMITS,
    events: { total: events.length, visitor_events: events.length - signals, tool_signals: signals, period, files: Object.entries(PER_EVENT).map(([f, b]) => file(f, events.length * b, events.length > LIMITS.events_per_file)) },
    addresses: { source_keys: addresses + left + notAddress, included: addresses, merged, not_an_address: notAddress, not_global: left, not_global_reasons: reasons, from_memory: fromMemory, undecided, period: addressPeriod, files: Object.entries(PER_ADDRESS).map(([f, b]) => file(f, 400 + addresses * b)) },
  };
}

// The remembered visitors a window's address file adds to the ones with
// events at hand, and how many a filter could not judge.
export function rememberedAddresses({ memory, since, have, filters }) {
  const add = [];
  let undecided = 0;
  const rule = filters.rule || { planted_credential_reused: 'COR-008', planted_credential_returned: 'HT-001', planted_instruction_followed: 'AGT-001', many_credentials_tried: 'COR-007', credential_collection: 'EXF-001' }[filters.group] || (filters.group?.startsWith('rule:') ? filters.group.slice(5) : '');
  for (const m of memory.by.values()) {
    if (have.has(m.source) || localityOf(m.source) !== 'internet') continue;
    const visits = m._visits.filter((v) => ms(v.last_seen) >= since);
    if (!visits.length) continue;
    const judge = (v) => {
      if (filters.group === 'canary_touched') return null;
      if (filters.severity && SEV.indexOf(v.max_severity) < SEV.indexOf(filters.severity)) return false;
      if (rule && !v.rule_ids.includes(rule)) return false;
      const reading = filters.reading || (filters.group === 'reads_as_person' ? 'likely_human' : '');
      return reading ? (v.reading ? v.reading.assessment === reading : null) : true;
    };
    const said = visits.map(judge);
    if (said.includes(true)) add.push({ source: m.source, first: visits.at(-1).first_seen, last: visits[0].last_seen });
    else if (said.includes(null)) undecided++;
  }
  return { add, undecided };
}

// ---- A notice that counts many ----------------------------------------------------------------------

const FOLDED = { 'AGT-001': (n) => `${n} times an instruction planted for AI agents was followed`, 'HT-001': (n) => `${n} uses of a planted credential` };
const when = (t) => new Date(ms(t)).toLocaleString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }).replace(' at ', ' ');
export function foldedNotice(rule, kind, severity, events) {
  const mine = events.filter((e) => e.rule_ids.includes(rule) && e.classification !== 'correlation_signal').sort((a, b) => ms(a.time) - ms(b.time));
  if (mine.length < 2) return null;
  const by = new Map();
  for (const e of mine) if (e.source) by.set(e.source, (by.get(e.source) || 0) + 1);
  const [since, until] = [mine[0].time, mine.at(-1).time];
  return {
    kind, severity, overflow: true, rule_id: rule, at: ms(until), title: FOLDED[rule](mine.length), link: { route: 'event', id: mine.at(-1).id },
    summary: `Between ${when(since)} and ${when(until)} UTC, ${mine.length} events match rule ${rule}, from ${by.size} addresses. They came faster than the inbox lists them, so they are counted together; some may also have a notice of their own.`,
    events: { rule, since, until, count: mine.length, source_count: by.size, sources: [...by].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([source, n]) => ({ source, locality: localityOf(source), events: n })), period: { since, until, covers_since: since, complete: true, limited_by: '', note: '' } },
  };
}
