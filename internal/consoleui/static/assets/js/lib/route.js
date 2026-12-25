// Hash routing and filter normalization. Everything that comes from the URL
// is untrusted input: route parameters are matched against closed patterns
// and filter values against the contract's vocabularies before use.

import { CLASSIFICATIONS, SENSOR_KINDS, SEVERITIES, WINDOWS, INVESTIGATION_STATUSES, AUDIT_ACTIONS, severityRank } from './taxonomy.js';
import { isNodeFilter, matchesNodeFilter } from './origin.js';
import { isSectionId, isAccountId } from './settings.js';
import { isRoleId } from './perms.js';

const EVENT_ID = /^[0-9a-f]{32}$/;
const OPAQUE_ID = /^[A-Za-z0-9_.-]{1,128}$/;
const SENSOR_ID = /^[A-Za-z0-9_.:-]{1,64}$/;
const RULE_ID = /^[A-Za-z0-9_.:-]{1,64}$/;
const ACTOR = /^[A-Za-z0-9_.@-]{1,64}$/;
const MAX_SOURCE_BYTES = 255;
const MAX_QUERY_CHARS = 128;

export const isEventId = (v) => typeof v === 'string' && EVENT_ID.test(v);
export const isOpaqueId = (v) => typeof v === 'string' && OPAQUE_ID.test(v);
// Attacker-session ids: 32 lowercase hex (derived, not persisted).
export const isSessionId = (v) => typeof v === 'string' && EVENT_ID.test(v);

// Filters of the list of visits: a window, an exact source key, and (round
// 11, filtered by the server) a minimum severity, a reading, one rule, and a
// group of the visit groups ("planted_credential_reused", "rule:PI-001").
export const READINGS = Object.freeze(['possibly_ai_agent', 'likely_automated', 'likely_human', 'inconclusive']);
const GROUP = /^([a-z][a-z_]{2,48}|rule:[A-Za-z0-9_.-]{1,64})$/;
export const SESSION_FILTER_KEYS = Object.freeze(['severity', 'reading', 'rule', 'group', 'seen']);
// Whether a visitor had been here before (contract r12, visitor memory).
export const SEEN_FILTERS = Object.freeze(['first_time', 'before']);
export function normalizeSessionFilters(query) {
  const out = { window: normalizeWindow(query?.window) };
  if (isSourceKey(query?.source)) out.source = query.source;
  if (SEVERITIES.includes(query?.severity)) out.severity = query.severity;
  if (READINGS.includes(query?.reading)) out.reading = query.reading;
  if (typeof query?.rule === 'string' && RULE_ID.test(query.rule)) out.rule = query.rule;
  if (typeof query?.group === 'string' && GROUP.test(query.group)) out.group = query.group;
  if (SEEN_FILTERS.includes(query?.seen)) out.seen = query.seen;
  return out;
}

// Order of the list of sources. The server orders the whole list (round 11).
export const SOURCE_SORTS = Object.freeze(['severity', 'events', 'last_seen', 'canary_touches']);
export const normalizeSourceSort = (v) => (SOURCE_SORTS.includes(v) ? v : SOURCE_SORTS[0]);

// The two lists of sources: who came in a window, and everybody the console
// remembers. The second has its own periods (by last visit) and orders.
export const REMEMBERED_WINDOWS = Object.freeze(['24h', '7d', '30d', '90d', 'all']);
export const REMEMBERED_SORTS = Object.freeze(['last_seen', 'first_seen', 'visits', 'severity', 'events']);
export function normalizeSourceQuery(query) {
  if (query?.scope === 'remembered') {
    return {
      scope: 'remembered',
      window: REMEMBERED_WINDOWS.includes(query.window) ? query.window : 'all',
      sort: REMEMBERED_SORTS.includes(query.sort) ? query.sort : REMEMBERED_SORTS[0],
    };
  }
  const out = { window: normalizeWindow(query?.window), sort: normalizeSourceSort(query?.sort) };
  if (SEEN_FILTERS.includes(query?.seen)) out.seen = query.seen;
  return out;
}

export const TECHNIQUE_FRAMEWORKS = Object.freeze(['mitre-attack', 'mitre-atlas', 'owasp-llm-2025']);
export function normalizeFramework(value) {
  return TECHNIQUE_FRAMEWORKS.includes(value) ? value : TECHNIQUE_FRAMEWORKS[0];
}

export function isSourceKey(v) {
  return typeof v === 'string' && v.length > 0 && new TextEncoder().encode(v).length <= MAX_SOURCE_BYTES;
}

// encodeURIComponent leaves !'()* unescaped; the DOM layer only accepts a
// narrower character set in hrefs, so escape those too.
export function encodeSegment(value) {
  return encodeURIComponent(String(value)).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function decodeSegment(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

// href('events', id) → "#/events/<id>"; query values that are empty are dropped.
export function href(...parts) {
  let query = null;
  if (parts.length && typeof parts[parts.length - 1] === 'object' && parts[parts.length - 1] !== null) {
    query = parts.pop();
  }
  const path = parts.map((p, i) => (i === 0 ? String(p) : encodeSegment(p))).join('/');
  const qs = query ? toQuery(query) : '';
  return `#/${path}${qs ? `?${qs}` : ''}`;
}

export function toQuery(obj) {
  const out = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null || v === '' || v === false) continue;
    out.push(`${encodeSegment(k)}=${encodeSegment(v === true ? '1' : v)}`);
  }
  return out.join('&');
}

// Screens the router knows. A path that matches nothing is "not_found".
const ROUTES = [
  { name: 'overview', pattern: [] },
  { name: 'overview', pattern: ['overview'] },
  { name: 'events', pattern: ['events'] },
  { name: 'event', pattern: ['events', ':id'], valid: (p) => isEventId(p.id) },
  { name: 'sources', pattern: ['sources'] },
  { name: 'source', pattern: ['sources', ':source'], valid: (p) => isSourceKey(p.source) },
  { name: 'sensors', pattern: ['sensors'] },
  { name: 'rules', pattern: ['rules'] },
  { name: 'recommendations', pattern: ['recommendations'] },
  { name: 'node', pattern: ['node'] },
  { name: 'investigations', pattern: ['investigations'] },
  { name: 'investigation', pattern: ['investigations', ':id'], valid: (p) => isOpaqueId(p.id) },
  { name: 'audit', pattern: ['audit'] },
  { name: 'fleet', pattern: ['fleet'] },
  { name: 'fleet', pattern: ['fleet', 'nodes'] },
  { name: 'fleet_node', pattern: ['fleet', 'nodes', ':id'], valid: (p) => /^[0-9a-f]{32}$/.test(p.id) },
  { name: 'guide', pattern: ['guide'] },
  { name: 'sessions', pattern: ['sessions'] },
  { name: 'attack_session', pattern: ['sessions', ':id'], valid: (p) => isSessionId(p.id) },
  { name: 'techniques', pattern: ['techniques'] },
  { name: 'decoys', pattern: ['decoys'] },
  { name: 'honeytokens', pattern: ['honeytokens'] },
  { name: 'digest', pattern: ['digest'] },
  { name: 'campaigns', pattern: ['campaigns'] },
  { name: 'campaign', pattern: ['campaigns', ':id'], valid: (p) => /^cmp_[0-9a-z]{4,64}$/.test(p.id) },
  { name: 'posture', pattern: ['posture'] },
  // Round 8: the in-console notification inbox.
  { name: 'inbox', pattern: ['inbox'] },
  // Settings: your account and, for admins, administration. A section id
  // comes from a closed list; an account id from its three closed shapes.
  { name: 'settings', pattern: ['settings'] },
  { name: 'settings', pattern: ['settings', ':section'], valid: (p) => isSectionId(p.section) },
  { name: 'settings_account', pattern: ['settings', 'accounts', ':id'], valid: (p) => isAccountId(p.id) },
  // A role by id (built-in names or role_<12 hex>), or `new` for the editor.
  { name: 'settings_role', pattern: ['settings', 'roles', ':id'], valid: (p) => isRoleId(p.id) || p.id === 'new' },
  { name: 'login', pattern: ['login'] },
];

export function parseHash(hash) {
  let raw = String(hash ?? '');
  if (raw.startsWith('#')) raw = raw.slice(1);
  if (raw.startsWith('/')) raw = raw.slice(1);
  const qi = raw.indexOf('?');
  const pathPart = qi >= 0 ? raw.slice(0, qi) : raw;
  const queryPart = qi >= 0 ? raw.slice(qi + 1) : '';
  const segments = pathPart.split('/').filter((s) => s !== '');
  const query = {};
  for (const pair of queryPart.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const k = decodeSegment((eq >= 0 ? pair.slice(0, eq) : pair).replace(/\+/g, ' '));
    const v = decodeSegment((eq >= 0 ? pair.slice(eq + 1) : '').replace(/\+/g, ' '));
    if (k === null || v === null) continue;
    if (!Object.hasOwn(query, k)) query[k] = v;
  }
  for (const route of ROUTES) {
    if (route.pattern.length !== segments.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < segments.length; i++) {
      const want = route.pattern[i];
      if (want.startsWith(':')) {
        const decoded = decodeSegment(segments[i]);
        if (decoded === null) { ok = false; break; }
        params[want.slice(1)] = decoded;
      } else if (want !== segments[i]) {
        ok = false;
        break;
      }
    }
    if (!ok) continue;
    if (route.valid && !route.valid(params)) return { name: 'not_found', params: {}, query, path: pathPart };
    return { name: route.name, params, query, path: pathPart };
  }
  return { name: 'not_found', params: {}, query, path: pathPart };
}

// The window a screen opens with when its link names none: 24 hours, or the
// operator's "default time window" preference (set once by the shell).
let defaultWindow = '24h';
export function setDefaultWindow(value) {
  defaultWindow = WINDOWS.includes(value) ? value : '24h';
  return defaultWindow;
}

// The window chosen on one screen goes along to the next one that has a
// window. `carryWindow` returns the address with it written in, so what the
// address bar says is what the page shows, also to whoever gets the link.
// Only a page that opens (`note`) sets the choice; a prefetch just reads it.
const WINDOWED = Object.freeze({ overview: WINDOWS, sources: WINDOWS, sessions: WINDOWS, digest: ['24h', '7d'], techniques: WINDOWS, honeytokens: WINDOWS, decoys: WINDOWS });
let chosenWindow = '';
export const forgetWindow = () => { chosenWindow = ''; };
export function carryWindow(hash, { note = false } = {}) {
  const route = parseHash(hash);
  const allowed = WINDOWED[route.name];
  if (!allowed || route.query.scope === 'remembered') return hash;
  const asked = route.query.window;
  if (allowed.includes(asked)) { if (note) chosenWindow = asked; return hash; }
  const own = route.name === 'digest' ? '24h' : defaultWindow;
  if (asked || !chosenWindow || chosenWindow === own || !allowed.includes(chosenWindow)) return hash;
  return withQuery(route, { window: chosenWindow });
}

// The digest's windows (lib/catalogs.js re-exports them).
export const DIGEST_WINDOWS = Object.freeze(['24h', '7d']);
export const normalizeDigestWindow = (w) => (DIGEST_WINDOWS.includes(w) ? w : '24h');

export function normalizeWindow(value) {
  return WINDOWS.includes(value) ? value : defaultWindow;
}

export function normalizeStatus(value) {
  return INVESTIGATION_STATUSES.includes(value) ? value : '';
}

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

export function isRfc3339(value) {
  return typeof value === 'string' && RFC3339.test(value) && !Number.isNaN(Date.parse(value));
}

// `node` selects one origin: "local" or an enrolled node's id (forwarded
// evidence on a hub). The other keys predate forwarding.
export const EVENT_FILTER_KEYS = Object.freeze(['node', 'classification', 'sensor', 'kind', 'source', 'rule', 'severity', 'since', 'until', 'q']);

const FILTER_VALIDATORS = {
  node: isNodeFilter,
  classification: (v) => CLASSIFICATIONS.includes(v),
  sensor: (v) => SENSOR_ID.test(v),
  kind: (v) => SENSOR_KINDS.includes(v),
  source: (v) => isSourceKey(v),
  rule: (v) => RULE_ID.test(v),
  severity: (v) => SEVERITIES.includes(v),
  since: isRfc3339,
  until: isRfc3339,
  q: (v) => v.length <= MAX_QUERY_CHARS,
};

// Keep only contract-valid filters. Rejected keys are reported so the UI can
// say which part of a pasted link it ignored instead of failing silently.
export function normalizeEventFilters(query) {
  const filters = {};
  const rejected = [];
  for (const key of EVENT_FILTER_KEYS) {
    const raw = query?.[key];
    if (raw === undefined || raw === '') continue;
    const value = key === 'q' ? String(raw) : String(raw).trim();
    if (FILTER_VALIDATORS[key](value)) filters[key] = value;
    else rejected.push(key);
  }
  if (filters.since && filters.until && Date.parse(filters.since) > Date.parse(filters.until)) {
    delete filters.since;
    delete filters.until;
    rejected.push('since', 'until');
  }
  return { filters, rejected };
}

export function normalizeAuditFilters(query) {
  const out = {};
  if (AUDIT_ACTIONS.includes(query?.action)) out.action = query.action;
  if (typeof query?.actor === 'string' && ACTOR.test(query.actor)) out.actor = query.actor;
  return out;
}

// Client-side twin of the server's /events filter, for the SSE stream (the
// server filters the stream by node only). Semantics follow the contract:
// origin ("local" = no `node` on the event), exact matches, minimum severity,
// inclusive time bounds, and case-insensitive substring q over summary,
// source and rule ids.
export function matchesEventFilters(ev, filters) {
  if (!ev || typeof ev !== 'object') return false;
  const f = filters || {};
  if (f.node && !matchesNodeFilter(ev, f.node)) return false;
  if (f.classification && ev.classification !== f.classification) return false;
  if (f.sensor && ev.sensor?.id !== f.sensor) return false;
  if (f.kind && ev.sensor?.kind !== f.kind) return false;
  if (f.source && ev.source !== f.source) return false;
  const rules = Array.isArray(ev.rule_ids) ? ev.rule_ids : [];
  if (f.rule && !rules.includes(f.rule)) return false;
  if (f.severity && severityRank(ev.severity) < severityRank(f.severity)) return false;
  const t = Date.parse(ev.time);
  if (f.since && !(t >= Date.parse(f.since))) return false;
  if (f.until && !(t <= Date.parse(f.until))) return false;
  if (f.q) {
    const needle = f.q.toLowerCase();
    const hay = [ev.summary, ev.source, ...rules].map((s) => String(s ?? '').toLowerCase());
    if (!hay.some((s) => s.includes(needle))) return false;
  }
  return true;
}

// Identity of the view a route renders, ignoring query keys that only change
// an overlay (e.g. the event drawer's `event`). Two routes with the same key
// update in place instead of re-rendering the screen.
export function viewKey(route, ignore = []) {
  const q = route?.query || {};
  const keys = Object.keys(q).filter((k) => !ignore.includes(k) && q[k] !== '').sort();
  const params = route?.params || {};
  const p = Object.keys(params).sort().map((k) => `${k}=${params[k]}`).join('&');
  return `${route?.name || ''}|${p}|${keys.map((k) => `${k}=${q[k]}`).join('&')}`;
}

// Rebuild a route hash with some query keys changed ('' or null removes).
export function withQuery(route, patch) {
  const q = { ...(route?.query || {}) };
  for (const [k, v] of Object.entries(patch || {})) {
    if (v === null || v === undefined || v === '') delete q[k];
    else q[k] = v;
  }
  const path = route?.path ? `#/${route.path}` : '#/';
  const qs = toQuery(q);
  return qs ? `${path}?${qs}` : path;
}

// Where a sign-in lands: the page that was asked for, unless it was open for
// somebody else. A link opened before anyone was signed in (`openedFor` is
// '') is the reader's to follow.
export function pageAfterSignIn(page, openedFor, name) {
  if (!page || parseHash(page).name === 'login' || (openedFor && openedFor !== name)) return '#/overview';
  return page;
}
