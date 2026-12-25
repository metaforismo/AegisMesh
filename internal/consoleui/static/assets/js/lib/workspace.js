// The investigation workspace (contract r8, section 3) and opening a case
// from a campaign or a session (section 2): validation of the new fields,
// the summary strip (from the server's `summary`, or computed from the
// attached events on an older server), evidence grouped by source, the
// activity feed merged with notes in time order, the assignee picker's
// choices, the list's filters and the "Assigned to me" default, the
// prefilled draft and a guard against double submission. Pure logic;
// screens/investigation*.js draw it.

import { INVESTIGATION_STATUSES, PRIORITIES, SEVERITIES, severityRank } from './taxonomy.js';
import { isOpaqueId, isSessionId } from './route.js';
import { isCampaignId, plural } from './insight.js';

export const MAX_EVIDENCE = 200;
// The status flow the API supports, in order. "Monitoring" is the
// in-progress step: someone is watching it.
export const STATUS_FLOW = INVESTIGATION_STATUSES;
export const STATUS_WORDS = Object.freeze({
  open: { label: 'Open', hint: 'New or waiting for someone to pick it up' },
  monitoring: { label: 'Monitoring', hint: 'In progress: someone is watching it' },
  closed: { label: 'Closed', hint: 'Done; the evidence and notes stay' },
});

export const ACTIVITY_KINDS = Object.freeze(['created', 'status', 'priority', 'title', 'assignee', 'note', 'attach', 'detach', 'archive', 'restore']);
const ACTIVITY_WORDS = Object.freeze({
  created: { verb: 'opened the case', icon: 'plus' },
  status: { verb: 'changed the status', icon: 'refresh' },
  priority: { verb: 'changed the priority', icon: 'flag' },
  title: { verb: 'renamed it', icon: 'settings' },
  assignee: { verb: 'changed the assignee', icon: 'user' },
  note: { verb: 'added a note', icon: 'digest' },
  attach: { verb: 'attached evidence', icon: 'plus' },
  detach: { verb: 'detached evidence', icon: 'close' },
  archive: { verb: 'archived the case', icon: 'inbox' },
  restore: { verb: 'restored the case', icon: 'refresh' },
});
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const isTime = (v) => typeof v === 'string' && RFC3339.test(v) && !Number.isNaN(Date.parse(v));
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g;
const text = (v, max = 300) => (typeof v === 'string' ? Array.from(v.replace(UNSAFE, '')).slice(0, max).join('') : '');
// Principal ids: configured (cfg:name), managed (acc_…), single sign-on
// (oidc:…). Opaque beyond that; they never reach a URL.
const PRINCIPAL_ID = /^(cfg:[A-Za-z0-9_.@-]{1,64}|acc_[a-z0-9]{4,64}|oidc:[0-9a-f]{6,64}|[A-Za-z0-9_.:@-]{1,128})$/;
export const isPrincipalId = (v) => typeof v === 'string' && PRINCIPAL_ID.test(v);

// ---- The record ---------------------------------------------------------------

export function normalizeOrigin(o) {
  if (!o || typeof o !== 'object') return null;
  if (o.kind === 'campaign' && isCampaignId(o.id)) return { kind: 'campaign', id: o.id };
  if (o.kind === 'session' && isSessionId(o.id)) return { kind: 'session', id: o.id };
  return null;
}

export function normalizeActivity(list) {
  return (Array.isArray(list) ? list : []).filter((a) => a && typeof a === 'object' && ACTIVITY_KINDS.includes(a.kind) && isTime(a.at)).map((a) => ({
    at: a.at, kind: a.kind,
    actorId: isPrincipalId(a.actor_id) ? a.actor_id : '',
    actorName: text(a.actor_name, 80) || 'unknown',
    detail: text(a.detail, 300),
  }));
}

// Which round-8 fields the server sent. An older server has none of them,
// and the workspace then draws what it can (notes, evidence) as before.
export function workspaceFeatures(inv) {
  const o = inv && typeof inv === 'object' ? inv : {};
  return {
    assignee: 'assignee' in o,
    activity: Array.isArray(o.activity),
    summary: Boolean(o.summary && typeof o.summary === 'object'),
    origin: 'origin' in o,
    // Round 11: evidence kept with the case, and an end for it.
    evidence: Array.isArray(o.evidence),
    archive: 'archived_at' in o,
  };
}

// The summary strip: the server's `summary`, or the same figures computed
// from the attached events still indexed (`computed: true`, said on screen).
export function summaryOf(inv) {
  const s = inv?.summary;
  if (s && typeof s === 'object') {
    return {
      computed: false,
      sources: Number.isInteger(s.sources) ? s.sources : null,
      sensors: (Array.isArray(s.sensors) ? s.sensors : []).filter((x) => typeof x === 'string' && x),
      firstSeen: isTime(s.first_seen) ? s.first_seen : '',
      lastSeen: isTime(s.last_seen) ? s.last_seen : '',
      maxSeverity: SEVERITIES.includes(s.max_severity) ? s.max_severity : '',
      ruleIds: (Array.isArray(s.rule_ids) ? s.rule_ids : []).filter((r) => typeof r === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(r)),
    };
  }
  const events = Array.isArray(inv?.events) ? inv.events : [];
  const sources = new Set();
  const sensors = new Set();
  const rules = new Set();
  let first = '';
  let last = '';
  let max = '';
  for (const e of events) {
    if (e.source) sources.add(e.source);
    if (e.sensor?.id) sensors.add(e.sensor.id);
    for (const r of e.rule_ids || []) rules.add(r);
    if (isTime(e.time)) {
      if (!first || Date.parse(e.time) < Date.parse(first)) first = e.time;
      if (!last || Date.parse(e.time) > Date.parse(last)) last = e.time;
    }
    if (severityRank(e.severity) > severityRank(max)) max = e.severity;
  }
  return { computed: true, sources: sources.size, sensors: [...sensors].sort(), firstSeen: first, lastSeen: last, maxSeverity: max, ruleIds: [...rules].sort() };
}

// Attached evidence grouped by source (sessions are derived per source),
// the group with the most recent event first; each group newest first.
export function groupEvidence(events) {
  const groups = new Map();
  for (const e of Array.isArray(events) ? events : []) {
    const key = typeof e?.source === 'string' ? e.source : '';
    if (!groups.has(key)) groups.set(key, { source: key, events: [], sensors: new Set(), latest: '', maxSeverity: '' });
    const g = groups.get(key);
    g.events.push(e);
    if (e.sensor?.id) g.sensors.add(e.sensor.id);
    if (isTime(e.time) && (!g.latest || Date.parse(e.time) > Date.parse(g.latest))) g.latest = e.time;
    if (severityRank(e.severity) > severityRank(g.maxSeverity)) g.maxSeverity = e.severity;
  }
  const t = (v) => (v ? Date.parse(v) : -Infinity);
  return [...groups.values()]
    .map((g) => ({ ...g, sensors: [...g.sensors].sort(), events: g.events.slice().sort((a, b) => t(b.time) - t(a.time)) }))
    .sort((a, b) => t(b.latest) - t(a.latest) || (a.source < b.source ? -1 : 1));
}

// The activity feed merged with the notes, oldest first. A note appears
// once, as the note (its activity entry would repeat it). Ties keep
// activity before the note it produced, and each list's own order.
export function mergeFeed(activity, notes) {
  const out = [];
  normalizeActivity(activity).forEach((a, i) => {
    if (a.kind !== 'note') out.push({ type: 'activity', at: a.at, order: i, ...a });
  });
  (Array.isArray(notes) ? notes : []).forEach((n, i) => {
    if (!n || typeof n.text !== 'string') return;
    out.push({ type: 'note', at: isTime(n.time) ? n.time : '', order: 100000 + i, author: text(n.author, 80) || 'unknown', text: n.text, pending: n.pending === true });
  });
  const t = (x) => (x.at ? Date.parse(x.at) : Infinity);
  return out.sort((a, b) => t(a) - t(b) || a.order - b.order);
}

export function activityWords(kind) {
  return ACTIVITY_WORDS[kind] || { verb: 'changed it', icon: 'history' };
}

// The record's own words for evidence taken over from a visit or a campaign
// carry an id and one number for two kinds of record.
export function activityDetail(text) {
  const m = /^attached (\d+) events? from (session|campaign) \S+$/.exec(String(text ?? ''));
  return m ? `${m[1]} from the ${m[2] === 'session' ? 'visit' : 'campaign'}, signals included` : String(text ?? '');
}

// ---- Evidence kept with the case (round 11) --------------------------------------

// What an operator needs to know about each attached event: will it still be
// here when someone asks? The order is the one a reader should worry in.
export const EVIDENCE_STATES = Object.freeze({
  altered: { label: 'Altered', short: 'altered', text: 'The copy kept with this case is missing or was changed after it was stored. Do not rely on it.' },
  gone: { label: 'Gone', short: 'gone', text: 'It can no longer be read here. Only its id is left on the case.' },
  indexed: { label: 'Only in memory', short: 'only in memory', text: 'No copy is kept with this case. It can be read now, but not once newer events push it out.' },
  kept: { label: 'Kept', short: 'kept with this case', text: 'A copy is stored with this case, and it still matches its hash.' },
});
export const EVIDENCE_REASONS = Object.freeze({
  attached_before: 'attached before cases kept copies',
  not_indexed: 'it could not be read when it was attached',
  encryption: 'evidence is encrypted at rest, and a copy would not be',
  disabled: 'keeping copies is turned off on this server',
  case_limit: 'this case already keeps as much as one case may (8 MiB)',
  total_limit: 'all cases together already keep as much as they may',
  disk_low: 'the disk was too full',
  unverifiable: 'the event did not match its own hash',
  hash_mismatch: 'the copy does not match its hash',
  copy_missing: 'the copy is missing',
});
// Attaching the same event again tries to keep a copy again.
const RETRY = new Set(['case_limit', 'total_limit', 'disk_low']);

// Per state: how many, why, and which ids. Null from an older server.
export function evidenceLedger(inv) {
  if (!Array.isArray(inv?.evidence)) return null;
  const items = inv.evidence.filter((e) => e && typeof e.event_id === 'string' && Object.hasOwn(EVIDENCE_STATES, e.state))
    .map((e) => ({ id: e.event_id, state: e.state, reason: Object.hasOwn(EVIDENCE_REASONS, e.reason) ? e.reason : '', searched: isTime(e.searched_at), kept: isTime(e.kept_at) ? e.kept_at : '' }));
  const by = Object.fromEntries(Object.keys(EVIDENCE_STATES).map((k) => [k, items.filter((e) => e.state === k)]));
  return { items, by, total: items.length, retry: by.indexed.filter((e) => RETRY.has(e.reason)).map((e) => e.id), of: new Map(items.map((e) => [e.id, e])) };
}

// Whether detaching an event has to be confirmed: always, unless the record
// says outright that this case holds no copy of it. An unknown state, a
// missing entry and an older server ask.
export function detachAsks(inv, eventId) {
  const state = evidenceLedger(inv)?.of.get(eventId)?.state;
  return state !== 'indexed' && state !== 'gone';
}

// "All 16 events are kept with this case." or "12 kept with this case, 3
// only in memory and 1 gone."
// "10 events and 5 signals": what visitors did and what AegisMesh wrote about
// it are two things. Without every event at hand the two are not told apart.
export function tallyText(events, total) {
  const list = Array.isArray(events) ? events : [];
  const signals = list.length === total ? list.filter((e) => e?.classification === 'correlation_signal').length : 0;
  return [total - signals ? plural(total - signals, 'event') : '', signals ? plural(signals, 'signal') : ''].filter(Boolean).join(' and ');
}

// The same for a whole case. The server's own split counts when it adds up to
// what is attached; what it leaves could not be read, and is said as that.
// `rest: false` where the line says so itself.
export function caseTally(inv, { total = eventCountOf(inv), rest = true } = {}) {
  for (const x of [inv?.summary, inv]) {
    const [e, s] = [x?.visitor_events, x?.tool_signals];
    if (!Number.isInteger(e) || !Number.isInteger(s) || e < 0 || s < 0 || e + s > total || !(e + s)) continue;
    const left = total - e - s;
    const words = [e ? plural(e, 'event') : '', s ? plural(s, 'signal') : ''].filter(Boolean);
    return left && rest ? `${words.join(', ')} and ${left} that cannot be read` : words.join(' and ');
  }
  return tallyText(inv?.events, total);
}

export function ledgerText(l, words = '') {
  if (!l || !l.total) return '';
  if (l.by.kept.length === l.total) return l.total === 1 ? 'The event is kept with this case.' : `All ${words || `${l.total} events`} are kept with this case.`;
  const parts = ['kept', 'indexed', 'gone', 'altered'].filter((k) => l.by[k].length).map((k) => `${l.by[k].length} ${EVIDENCE_STATES[k].short}`);
  return `${parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`}.`;
}

// The first note of a case opened from a visit or a campaign is the server's
// record of how it began, signed with the opener's name. Nobody wrote it.
export const isOpeningNote = (text) => /^Opened from (session|campaign) /.test(String(text ?? ''));

export const isArchived = (inv) => isTime(inv?.archived_at);

// ---- Assignee -----------------------------------------------------------------

// Choices for the assignee picker: Unassigned, then you, then everyone else
// who may read investigations (the server's list), by name. The current
// assignee stays listed even when the list no longer includes them, so the
// picker never silently shows someone else.
export function assigneeOptions({ assignees = [], meId = '', meName = '', current = null, currentName = '' } = {}) {
  const seen = new Set();
  const out = [['', 'Unassigned']];
  const add = (id, label) => {
    if (!isPrincipalId(id) || seen.has(id)) return;
    seen.add(id);
    out.push([id, label]);
  };
  if (meId) add(meId, `You (${meName || meId})`);
  const list = (Array.isArray(assignees) ? assignees : []).filter((a) => a && isPrincipalId(a.id))
    .map((a) => ({ id: a.id, name: text(a.name, 80) || a.id }))
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const a of list) add(a.id, a.name);
  if (current && !seen.has(current)) add(current, `${currentName || current} (no longer eligible)`);
  return out;
}

// Fallback on a server without the assignee list: accounts whose role
// grants investigations.read, enabled, in the active tenant. `permsOf`
// maps a role id to its permissions (the roles list, or built-ins).
export function eligibleAssignees(accounts, permsOf, tenant = '') {
  return (Array.isArray(accounts) ? accounts : [])
    .filter((a) => a && isPrincipalId(a.id) && a.status !== 'disabled' && (!tenant || !Array.isArray(a.tenants) || a.tenants.includes(tenant)))
    .filter((a) => (permsOf(a.role) || []).includes('investigations.read'))
    .map((a) => ({ id: a.id, name: text(a.name, 80) || a.id, kind: a.kind }));
}

export function assigneeName(inv, options = []) {
  if (!inv?.assignee) return '';
  const hit = options.find(([id]) => id === inv.assignee);
  return text(inv.assignee_name, 80) || (hit ? hit[1].replace(/^You \((.*)\)$/, '$1') : inv.assignee);
}

// ---- The list -----------------------------------------------------------------

export const ASSIGNEE_FILTERS = Object.freeze(['anyone', 'me', 'unassigned']);
export const LIST_DEFAULT_KEY = 'aegismesh.investigations-view';

// The view the list opens with when the link names no assignee: "anyone"
// unless the operator chose "Assigned to me" (stored in this browser).
export function readListDefault(storage) {
  try {
    return storage?.getItem(LIST_DEFAULT_KEY) === 'me' ? 'me' : 'anyone';
  } catch {
    return 'anyone';
  }
}
export function writeListDefault(storage, value) {
  try {
    storage?.setItem(LIST_DEFAULT_KEY, value === 'me' ? 'me' : 'anyone');
    return true;
  } catch {
    return false;
  }
}

export function normalizeInvestigationFilters(query, fallback = 'anyone') {
  const status = INVESTIGATION_STATUSES.includes(query?.status) ? query.status : '';
  const assignee = ASSIGNEE_FILTERS.includes(query?.assignee) ? query.assignee : (ASSIGNEE_FILTERS.includes(fallback) ? fallback : 'anyone');
  return { status, assignee };
}

// Applied in the browser: the list is unpaged, and an older server knows
// neither the assignee filter nor the field.
export function filterInvestigations(list, { status = '', assignee = 'anyone' } = {}, meId = '') {
  return (Array.isArray(list) ? list : []).filter((i) => {
    if (status && i.status !== status) return false;
    if (assignee === 'me') return Boolean(meId) && i.assignee === meId;
    if (assignee === 'unassigned') return !i.assignee;
    return true;
  });
}

export const eventCountOf = (i) => (Number.isInteger(i?.event_count) ? i.event_count : Array.isArray(i?.event_ids) ? i.event_ids.length : 0);

// Open work first, then what is being watched, then closed; within each, the
// higher priority, then the latest change.
export function orderCases(list) {
  const t = (i) => Date.parse(i?.updated_at) || 0;
  return [...(Array.isArray(list) ? list : [])].sort((a, b) => INVESTIGATION_STATUSES.indexOf(a.status) - INVESTIGATION_STATUSES.indexOf(b.status)
    || PRIORITIES.indexOf(b.priority) - PRIORITIES.indexOf(a.priority) || t(b) - t(a));
}

// The list's title: work not closed, and how much of it is yours. `mine` is
// left out where the server has no assignee.
export function casesAnswer(list, meId = '') {
  const all = Array.isArray(list) ? list : [];
  const live = all.filter((i) => i.status !== 'closed');
  if (!all.length) return 'No cases yet';
  if (!live.length) return `No open cases, ${all.length} closed`;
  const head = `${live.length} open case${live.length === 1 ? '' : 's'}`;
  if (!meId || !live.some((i) => 'assignee' in i)) return head;
  const mine = live.filter((i) => i.assignee === meId).length;
  if (live.length === 1) return `${head}, ${mine ? '' : 'not '}assigned to you`;
  return `${head}, ${mine === 0 ? 'none' : mine === live.length ? 'all' : mine} assigned to you`;
}

// ---- Coming back to a case ------------------------------------------------------

// When each account was last shown each case, so a return can say what others
// changed since. Someone else signing in on the same browser has never been
// here. Case ids and times only, the newest 200 for each of the last eight
// accounts, in this browser: the server keeps no such record.
export const SEEN_KEY = 'aegismesh.cases-seen';
const SEEN_CASES = 200;
const SEEN_ACCOUNTS = 8;
const plainObject = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
function readSeen(storage) {
  try {
    return Object.fromEntries(Object.entries(plainObject(JSON.parse(storage?.getItem(SEEN_KEY) || '{}')))
      .filter(([who, v]) => isPrincipalId(who) && v && typeof v === 'object').slice(-SEEN_ACCOUNTS));
  } catch {
    return {};
  }
}
export function readCaseSeen(storage, who) {
  if (!isPrincipalId(who)) return {};
  return Object.fromEntries(Object.entries(plainObject(readSeen(storage)[who])).filter(([k, v]) => isOpaqueId(k) && isTime(v)).slice(-SEEN_CASES));
}
export function writeCaseSeen(storage, who, id, at) {
  if (!isPrincipalId(who) || !isOpaqueId(id) || !isTime(at)) return false;
  const mine = readCaseSeen(storage, who);
  delete mine[id];
  const { [who]: _, ...others } = readSeen(storage);
  try {
    storage?.setItem(SEEN_KEY, JSON.stringify(Object.fromEntries([...Object.entries(others), [who, Object.fromEntries([...Object.entries(mine), [id, at]].slice(-SEEN_CASES))]].slice(-SEEN_ACCOUNTS))));
    return true;
  } catch {
    return false;
  }
}

// Whether a feed entry is news to the reader: later than their last visit
// and not their own doing.
export function isNews(x, since, { meId = '', meName = '' } = {}) {
  if (!since || !x?.at || Date.parse(x.at) <= Date.parse(since)) return false;
  if (x.type === 'note') return !meName || x.author !== meName;
  return !meId || x.actorId !== meId;
}

// The attached events of one source as a visit the drawing understands: the
// same events in time order with the gaps between them. No reading is
// claimed, because the server gave none for this set.
export function evidenceTrack(group, id = '') {
  const list = (group?.events || []).filter((e) => isTime(e.time)).slice().sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  const at = (e) => Date.parse(e.time);
  return {
    id, source: group?.source || '', max_severity: group?.maxSeverity || '', event_count: list.length, phases: [],
    duration_ms: list.length ? at(list[list.length - 1]) - at(list[0]) : 0,
    timeline: list.map((e, i) => ({ event_id: e.id, node_id: 'local', time: e.time, gap_ms: i ? at(e) - at(list[i - 1]) : null, sensor: e.sensor?.id || '', kind: e.sensor?.kind || '', classification: e.classification, rule_ids: Array.isArray(e.rule_ids) ? e.rule_ids : [], summary: e.summary })),
  };
}

// The newest attached event per source, latest first: where to look for
// what came after.
// What the deletion check says (GET /investigations/{id}/deletion): how many
// copies would be destroyed that were found nowhere else, or could not be
// looked for. Both are as serious. Null when it is not that answer.
export function readDeletion(raw) {
  const n = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
  if (!raw || n(raw.only_here) === null || n(raw.unconfirmed) === null) return null;
  return { kept: n(raw.kept_events), events: n(raw.visitor_events), signals: n(raw.tool_signals), only: raw.only_here, unsure: raw.unconfirmed, note: typeof raw.note === 'string' ? raw.note.trim().slice(0, 800) : '', asOf: isTime(raw.as_of) ? raw.as_of : '', grave: raw.only_here + raw.unconfirmed > 0 };
}

export function newestPerSource(events) {
  const by = new Map();
  for (const e of Array.isArray(events) ? events : []) {
    if (typeof e?.source !== 'string' || !e.source || !isTime(e.time)) continue;
    if (!by.has(e.source) || Date.parse(e.time) > Date.parse(by.get(e.source))) by.set(e.source, e.time);
  }
  return [...by].map(([source, time]) => ({ source, time })).sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
}

// What to do next, from what the record says: nothing here is a verdict, and
// every step is the reader's to take. `fresh` is how many newer events the
// case's sources sent (null while unknown); the page lists them itself.
export function nextSteps(inv, { status = inv?.status, assignee = inv?.assignee, fresh = null, canWrite = false, meId = '', rules = [] } = {}) {
  const out = [];
  const notes = (Array.isArray(inv?.notes) ? inv.notes : []).filter((x) => !isOpeningNote(x?.text)).length;
  if (status !== 'closed') {
    if (canWrite && meId && 'assignee' in (inv || {}) && !assignee) out.push({ key: 'take' });
    if (canWrite && !notes) out.push({ key: 'note' });
    // Round 12: the server writes the steps for this case itself, the
    // reader's own logs first. Older ones: the guidance of the rules it cites.
    // A step without a rule after the first is about the record itself: not
    // for somebody who cannot write in it, or in an archived case.
    const own = (Array.isArray(inv?.next_steps) ? inv.next_steps : []).filter((x, i) => typeof x?.text === 'string' && x.text.trim() && (canWrite || !i || x.rule_id));
    if (own.length) {
      out.splice(0, out.length, ...own.slice(0, 8).map((x) => ({ key: 'check', rule: typeof x.rule_id === 'string' ? x.rule_id : '', text: x.text.trim() })), ...out.filter((x) => x.key !== 'note'));
    }
    const mine = new Set(own.length ? [] : summaryOf(inv).ruleIds);
    const told = new Set();
    for (const r of Array.isArray(rules) ? rules : []) {
      if (out.filter((x) => x.key === 'check').length >= 3) break;
      const text = typeof r?.guidance === 'string' ? r.guidance.trim() : '';
      if (!mine.has(r?.id) || !text || told.has(text)) continue;
      told.add(text);
      out.push({ key: 'check', rule: r.id, text });
    }
    if (canWrite && notes && status === 'open') out.push({ key: 'watch' });
    if (canWrite && notes && status === 'monitoring' && fresh === 0) out.push({ key: 'close' });
  } else if (fresh && canWrite) out.push({ key: 'reopen' });
  return out;
}

// ---- Opening a case from a campaign or a session ------------------------------

const clip = (s, n) => (Array.from(s).length > n ? `${Array.from(s).slice(0, n - 1).join('')}…` : s);

// The dialog's prefilled title and the count it states. A campaign's
// title comes from its label (server-composed words); a session's from its
// source key, which the operator can change before saving.
export function investigationDraft({ kind, label = '', source = '', id = '', eventCount = null, signals = 0 } = {}) {
  const count = Number.isInteger(eventCount) && eventCount >= 0 ? Math.min(eventCount, MAX_EVIDENCE) : null;
  const title = kind === 'campaign'
    ? clip(`Campaign: ${text(label, 160) || id}`, 200)
    : clip(`Visit from ${text(source, 160) || id}`, 200);
  const capped = Number.isInteger(eventCount) && eventCount > MAX_EVIDENCE;
  const what = count === null ? 'The member events will be attached' : signals > 0 && capped ? `${count} events and signals will be attached` : signals > 0 && signals < count ? `${plural(count - signals, 'event')} and the ${plural(signals, 'signal')} AegisMesh wrote about ${count - signals === 1 ? 'it' : 'them'} will be attached` : `${count === 1 ? 'One event' : `${count} events`} will be attached`;
  return {
    title,
    count,
    capped,
    sentence: `${what}${capped ? ` (the newest ${MAX_EVIDENCE} of ${eventCount}, newest per visit first)` : ''}. A first note records ${kind === 'campaign' ? 'the campaign’s basis and its caveat' : 'the visit and its caveat'}.`,
  };
}

export const isPriority = (v) => PRIORITIES.includes(v);
export const isInvestigationId = isOpaqueId;

// One submission at a time: while a request runs, a second submit (a
// double click, Enter twice) gets the same promise instead of a second
// request; afterwards it may run again (a refusal can be retried).
export function createSubmitGuard() {
  let inflight = null;
  return {
    run(fn) {
      if (inflight) return inflight;
      inflight = Promise.resolve().then(fn).finally(() => { inflight = null; });
      return inflight;
    },
    get busy() { return inflight !== null; },
  };
}
