// Memory of visitors in the mock (contract r12, ADR-0031): a summary of every
// address since a date, beyond what the index holds. Shapes follow
// docs/architecture/console-api.md, "Visitor memory". The earlier visits and
// the addresses only the memory knows are invented here, the same ones on
// every run. Synthetic data only.

const SEV = ['info', 'low', 'medium', 'high', 'critical'];
const HOUR = 3600e3;
const DAY = 24 * HOUR;
const IDLE = 30 * 60e3;
const ms = (t) => Date.parse(t);
const nano = (t) => new Date(t).toISOString().replace(/\.(\d{3})Z$/, '.$1000000Z');
const worse = (a, b) => (SEV.indexOf(b) > SEV.indexOf(a) ? b : a);
const union = (lists) => [...new Set(lists.flat())].sort();
const hash = (s) => { let h = 2166136261; for (const c of String(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; return h; };
const PER_SOURCE = 16;
const GONE = 'cmp_5e7a11ce0d1e';

export const MEMORY_STATES = ['on', 'unsaved', 'off', 'short'];
export const REMEMBERED_WINDOWS = { '1h': HOUR, '24h': DAY, '7d': 7 * DAY, '30d': 30 * DAY, '90d': 90 * DAY, all: Infinity };

const isAddress = (s) => /^[0-9.]+$|:/.test(s);

function visitOf(s, now) {
  // A visit may still be going on: not read yet.
  const open = now - ms(s.last_seen) < IDLE;
  return {
    first_seen: nano(ms(s.first_seen)), last_seen: nano(ms(s.last_seen)), event_count: s.event_count, max_severity: s.max_severity, sensors: s.sensors, sensor_kinds: s.sensor_kinds, rule_ids: s.rule_ids,
    reading: open || !s.actor ? null : { assessment: s.actor.assessment, version: 2, current: true }, campaign_id: s.campaign_id ?? null, session_id: s.id,
    _signals: s.classification_counts?.correlation_signal || 0, _canary: s.classification_counts?.canary_invocation || 0,
  };
}

function invented(start, h, like) {
  const heavy = h % 5 === 0;
  const kinds = like?.length ? like.slice(0, 1 + (h % like.length)) : ['http', ...(h % 2 ? ['mcp'] : [])];
  const reading = h % 7 === 0 ? null : { assessment: ['likely_automated', 'likely_automated', 'inconclusive', 'likely_human', 'possibly_ai_agent'][h % 5], version: h % 3 ? 2 : 1, current: h % 3 !== 0 };
  return {
    first_seen: nano(start), last_seen: nano(start + 5000 + (h % 900) * 1000), event_count: 3 + (h % 40), max_severity: heavy ? 'critical' : ['low', 'medium', 'high', 'low'][h % 4],
    sensors: kinds.map((k) => `${k}-front`), sensor_kinds: kinds, rule_ids: heavy ? ['EXF-001', 'HT-001'] : ['PRB-001'],
    reading, campaign_id: null, session_id: null, _signals: h % 3, _canary: kinds.includes('mcp') ? h % 4 : 0,
  };
}

// `sessions`: every visit the index can still show, each with its campaign
// and its reading.
export function remember({ sessions, now = Date.now(), state = 'on' }) {
  const complete = now - (state === 'short' ? 60 * HOUR : 8 * DAY);
  const status = {
    state: state === 'short' ? 'on' : state, reason: state === 'unsaved' ? 'file_damaged' : state === 'off' ? 'disabled' : '',
    counting_since: nano(now - 8 * DAY), complete_since: state === 'off' ? '' : nano(complete), limited_by: state === 'short' ? 'evictions' : 'counting_start',
    built_at: nano(now - 5 * HOUR), built_from_evidence: true, saved_at: state === 'unsaved' ? '' : nano(now - 60e3), max_age_days: 30, sources: 0, sources_matched_rule: 0, source_limit: 10000, visits_per_source: PER_SOURCE,
    evicted_sources: state === 'short' ? 412 : 0, refused_events: 0, unattributed_events: 0, unreadable_records: 0, gap: null, analysis_version: 2,
  };
  const by = new Map();
  if (state === 'off') return { status: { ...status, counting_since: '', built_at: '' }, by, campaigns: [], now };
  for (const s of sessions) {
    if (!isAddress(s.source)) { status.unattributed_events += s.event_count; continue; }
    if (!by.has(s.source)) by.set(s.source, []);
    by.get(s.source).push(visitOf(s, now));
  }
  for (const [source, visits] of by) {
    const h = hash(source);
    const first = Math.min(...visits.map((v) => ms(v.first_seen)));
    const room = first - HOUR - (now - 8 * DAY);
    if (h % 3 === 0 || room < DAY) continue;
    const like = visits[0].sensor_kinds.filter((k) => k !== 'correlation');
    for (let i = 1; i <= 1 + (h % 4); i++) visits.push(invented(now - 8 * DAY + (room * ((h % 97) / 97 + i)) / 6, h >>> i, like));
  }
  for (let i = 0; i < 12; i++) {
    const h = hash(`remembered ${i}`);
    const visits = Array.from({ length: 1 + (i % 3) }, (_, k) => invented(now - 7.5 * DAY + ((i * 7 + k * 31) % 100) / 100 * 5 * DAY, h >>> k));
    if (i < 4) Object.assign(visits[0], { campaign_id: GONE, max_severity: 'low', sensors: ['http-front', 'mcp-front'], sensor_kinds: ['http', 'mcp'], rule_ids: ['PRB-001'] });
    by.set(`198.51.100.${220 + i}`, visits);
  }
  const out = new Map();
  for (const [source, visits] of by) {
    visits.sort((a, b) => ms(b.first_seen) - ms(a.first_seen));
    const sum = (f) => visits.reduce((n, v) => n + v[f], 0);
    out.set(source, {
      source, first_seen: visits.at(-1).first_seen, last_seen: nano(Math.max(...visits.map((v) => ms(v.last_seen)))), events: sum('event_count'), signals: sum('_signals'), canary_invocations: sum('_canary'),
      visits: visits.length, visits_approximate: hash(source) % 11 === 0 && visits.length > 1, max_severity: visits.reduce((m, v) => worse(m, v.max_severity), ''),
      sensors: union(visits.map((v) => v.sensors)), sensors_truncated: false, kinds: union(visits.map((v) => v.sensor_kinds)), rule_ids: union(visits.map((v) => v.rule_ids)), _visits: visits,
    });
  }
  status.sources = out.size;
  status.sources_matched_rule = [...out.values()].filter((m) => m.rule_ids.length).length;
  const camps = new Map();
  for (const m of out.values()) for (const v of m._visits) if (v.campaign_id) { if (!camps.has(v.campaign_id)) camps.set(v.campaign_id, []); camps.get(v.campaign_id).push({ source: m.source, ...v }); }
  const campaigns = [...camps].map(([id, visits]) => {
    visits.sort((a, b) => ms(b.first_seen) - ms(a.first_seen));
    const oldest = [...visits].reverse();
    const second = oldest.find((v) => v.source !== oldest[0].source) || oldest[0];
    const counts = { inconclusive: 0, likely_automated: 0, likely_human: 0, possibly_ai_agent: 0 };
    for (const v of visits) if (v.reading) counts[v.reading.assessment]++;
    return {
      id, first_seen: oldest[0].first_seen, last_seen: nano(Math.max(...visits.map((v) => ms(v.last_seen)))), shared_since: second.first_seen, visits: visits.length, source_count: new Set(visits.map((v) => v.source)).size,
      event_count: visits.reduce((n, v) => n + v.event_count, 0), max_severity: visits.reduce((m, v) => worse(m, v.max_severity), ''), sensor_kinds: union(visits.map((v) => v.sensor_kinds)), rule_ids: union(visits.map((v) => v.rule_ids)),
      stages: ['discovery'], fingerprint_steps: 8, automation_counts: counts, _visits: visits,
    };
  });
  return { status, by: out, campaigns, now };
}

const clean = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !k.startsWith('_')));
export const publicMemory = (m) => (m ? clean(m) : null);
export const visitList = (m) => m._visits.slice(0, PER_SOURCE).map(clean);
export const withVisits = (m) => (m ? { ...clean(m), visit_list: visitList(m) } : null);

// Was this address here before `at`?
export function seenAt(memory, source, at) {
  const m = memory.by.get(source);
  if (m && ms(m.first_seen) < at) return 'before';
  return m && at >= ms(memory.status.complete_since) ? 'first_time' : 'unknown';
}
export function splitSeen(memory, sources, at) {
  const out = { first_time: 0, before: 0, unknown: 0 };
  for (const s of sources) out[seenAt(memory, s, at)]++;
  return out;
}

// Where one visit stands among its address's visits.
export function visitorOf(memory, source, firstSeen) {
  const m = memory.by.get(source);
  const at = ms(firstSeen);
  if (!m) return { seen: 'unknown', first_seen: '', visits: 0, earlier_visits: null, previous_visit: '', started_at: '' };
  const earlier = m._visits.filter((v) => ms(v.first_seen) < at);
  return { seen: earlier.length ? 'before' : at >= ms(memory.status.complete_since) ? 'first_time' : 'unknown', first_seen: m.first_seen, visits: m.visits, earlier_visits: m.visits_approximate ? null : earlier.length, previous_visit: earlier[0]?.first_seen || '', started_at: nano(at) };
}

const SORTS = {
  events: (a, b) => b.events - a.events,
  severity: (a, b) => SEV.indexOf(b.max_severity) - SEV.indexOf(a.max_severity) || ms(b.last_seen) - ms(a.last_seen),
  last_seen: (a, b) => ms(b.last_seen) - ms(a.last_seen),
  first_seen: (a, b) => ms(b.first_seen) - ms(a.first_seen),
  visits: (a, b) => b.visits - a.visits || ms(b.last_seen) - ms(a.last_seen),
  canary_touches: (a, b) => b.canary_invocations - a.canary_invocations,
};
export const REMEMBERED_SORTS = Object.keys(SORTS);

const figures = (m) => ({ source: m.source, events: m.events, first_seen: m.first_seen, last_seen: m.last_seen, sensors: m.sensors, kinds: m.kinds, canary_invocations: m.canary_invocations, signals: m.signals, max_severity: m.max_severity });

export function rememberedPage(memory, { window, sort, seen, limit, offset, asOf, indexed }) {
  const until = ms(asOf);
  const ref = until - (window === 'all' ? DAY : REMEMBERED_WINDOWS[window]);
  const all = [...memory.by.values()].filter((m) => window === 'all' || ms(m.last_seen) >= ref);
  const kept = all.filter((m) => !seen || seenAt(memory, m.source, ref) === seen).sort((a, b) => SORTS[sort](a, b) || (a.source < b.source ? -1 : 1));
  const next = offset + limit < kept.length ? Buffer.from(JSON.stringify({ s: 'remembered', w: window, by: sort, seen, o: offset + limit, t: asOf })).toString('base64url') : '';
  return {
    as_of: asOf, by_severity: Object.fromEntries([...SEV, 'none'].map((k) => [k, kept.filter((m) => (m.max_severity || 'none') === k).length])), next_cursor: next, sort, total: kept.length, window, scope: 'remembered', figures_from: 'memory',
    by_seen: splitSeen(memory, all.map((m) => m.source), ref), seen_reference: new Date(ref).toISOString(), window_coverage: null, visitor_memory: memory.status,
    sources: kept.slice(offset, offset + limit).map((m) => ({ ...figures(m), seen: seenAt(memory, m.source, ref), indexed_events: indexed(m.source), memory: publicMemory(m) })),
  };
}

export function rememberedSource(memory, key) {
  const m = memory.by.get(key);
  if (!m) return null;
  return { figures_from: 'memory', indexed_events: 0, events: [], next_cursor: '', inter_arrival: null, source: figures(m), latest_visit: visitorOf(memory, key, m._visits[0].first_seen), memory: withVisits(m), visitor_memory: memory.status };
}

export const campaignMemory = (memory, id) => memory.campaigns.find((c) => c.id === id) || null;
export const rememberedVisits = (c) => c._visits.slice(0, 50).map(clean);
export function rememberedCampaign(memory, id) {
  const c = campaignMemory(memory, id);
  if (!c) return null;
  return {
    id, label: '', figures_from: 'memory', memory: publicMemory(c), before_sample: true, remembered_visits: rememberedVisits(c), first_seen: c.first_seen, last_seen: c.last_seen, source_count: c.source_count, session_count: c.visits, event_count: c.event_count,
    max_severity: c.max_severity, sensor_kinds: c.sensor_kinds, rule_ids: c.rule_ids, stages: c.stages, sources: [...new Set(c._visits.map((v) => v.source))].slice(0, 100), automation_counts: c.automation_counts,
    fingerprint: null, steps: [], steps_truncated: true, sessions: [], sessions_truncated: true, session_ids: [], session_ids_truncated: true, visitor_memory: memory.status,
  };
}
