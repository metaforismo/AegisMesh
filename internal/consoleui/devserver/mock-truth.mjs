// Round 11 of the contract in the mock: figures that agree and say what they
// cover (window_coverage, visit groups, visitor events), filters and order
// for visits and sources, what else a visit is part of, and evidence kept
// with a case. Shapes follow docs/architecture/console-api.md, "Round 11"
// and "Evidence kept with investigations". Synthetic data only.

const SEV = ['info', 'low', 'medium', 'high', 'critical'];
const ms = (t) => Date.parse(t);
const nano = (t) => new Date(ms(t)).toISOString().replace(/\.(\d{3})Z$/, '.$1000000Z');
const iso = (n) => new Date(n).toISOString();

// ---- What a figure covers --------------------------------------------------------

// `events` is what the figures read. `cut`: more exist on disk, and `limit`
// says what keeps them out of reach.
export function coverage({ since, until, events, cut = false, limit = '', history = 'complete' }) {
  const oldest = events.reduce((m, e) => (m === '' || ms(e.time) < ms(m) ? e.time : m), '');
  const at = { since: iso(since), until: iso(until), oldest_readable: oldest ? nano(oldest) : '' };
  if (history === 'unavailable') return { ...at, status: 'unknown', limited_by: 'history_unavailable' };
  return { ...at, status: cut && (!oldest || ms(oldest) > since) ? 'partial' : 'full', limited_by: cut ? limit : '' };
}

// ---- Visit groups ------------------------------------------------------------------

const has = (id) => (s) => s.rule_ids.includes(id);
const FIXED = [
  ['planted_credential_reused', 'Planted credential used on another decoy', 'COR-008'],
  ['planted_credential_returned', 'Planted credential sent back', 'HT-001'],
  ['planted_instruction_followed', 'Planted instruction followed', 'AGT-001'],
  ['many_credentials_tried', 'Many different credentials tried', 'COR-007'],
  ['credential_collection', 'Requests consistent with collecting credentials', 'EXF-001'],
].map(([code, label, rule]) => [code, label, rule, has(rule)]);
const LAST = [
  ['reads_as_person', 'Reads as a person', '', (s) => s.actor?.assessment === 'likely_human'],
  ['canary_touched', 'Decoy tool called', '', (s) => (s.classification_counts?.canary_invocation || 0) > 0],
];

function table(rules) {
  const spoken = new Set(FIXED.map((f) => f[2]));
  const byRule = rules.filter((r) => (r.severity === 'high' || r.severity === 'critical') && !spoken.has(r.id))
    .sort((a, b) => SEV.indexOf(b.severity) - SEV.indexOf(a.severity) || (a.id < b.id ? -1 : 1))
    .map((r) => [`rule:${r.id}`, r.title, r.id, has(r.id)]);
  return [...FIXED, ...byRule, ...LAST];
}

export const visitSummary = (s) => ({
  id: s.id, source: s.source, first_seen: s.first_seen, last_seen: s.last_seen, duration_ms: s.duration_ms, event_count: s.event_count, sensors: s.sensors, sensor_kinds: s.sensor_kinds,
  classification_counts: s.classification_counts, rule_ids: s.rule_ids, max_severity: s.max_severity, campaign_id: s.campaign_id ?? null,
  actor: s.actor ? { assessment: s.actor.assessment, summary: s.actor.summary, basis: s.actor.basis } : null,
});

export function visitGroups({ window, asOf, sessions, rules, cover, bounds, withhold = false, seen = null }) {
  const counted = new Set();
  const shown = new Set();
  const grouped = new Set();
  const groups = [];
  for (const [code, label, rule, is] of table(rules)) {
    const mine = sessions.filter(is);
    if (!mine.length) continue;
    mine.forEach((s) => grouped.add(s.id));
    const sources = new Set(mine.map((s) => s.source));
    const fresh = [...sources].filter((x) => !counted.has(x)).length;
    const once = [...mine].sort((a, b) => SEV.indexOf(b.max_severity) - SEV.indexOf(a.max_severity) || ms(b.last_seen) - ms(a.last_seen)).filter((s, i, list) => list.findIndex((x) => x.source === s.source) === i);
    const examples = [...once.filter((s) => !shown.has(s.source)), ...once.filter((s) => shown.has(s.source))].slice(0, 3);
    examples.forEach((s) => shown.add(s.source));
    sources.forEach((x) => counted.add(x));
    const last = mine.reduce((m, s) => (m === '' || ms(s.last_seen) > ms(m) ? s.last_seen : m), '');
    groups.push({ code, label, rule_id: rule, visitors: sources.size, visits: mine.length, new_visitors: fresh, last_seen: withhold ? '' : last, examples: withhold ? [] : examples.map((s) => ({ ...visitSummary(s), ...(seen ? { seen: seen.of(s.source) } : {}) })), ...(seen ? { seen: seen.split(sources) } : {}) });
  }
  const none = sessions.filter((s) => !grouped.has(s.id));
  return {
    window, as_of: asOf, visitors: new Set(sessions.map((s) => s.source)).size, visits: sessions.length, groups,
    ungrouped: { visitors: new Set(none.map((s) => s.source)).size, visits: none.length }, examples_withheld: withhold,
    note: `Counts are distinct source keys and visits in the retained analysis sample; a visitor can be in several groups. Observations, not incidents or identities.${withhold ? ' Example visits are left out: this role does not grant evidence.read.' : ''}`,
    window_coverage: cover, bounds, ...(seen ? { seen: seen.split(new Set(sessions.map((s) => s.source))) } : {}),
  };
}

// ---- Filters and order ----------------------------------------------------------------

export const READINGS = ['possibly_ai_agent', 'likely_automated', 'likely_human', 'inconclusive'];

// The list's filters → a predicate, or the name of the one that is not valid.
export function sessionFilter(q, rules) {
  const tests = [];
  if (q.severity) { if (!SEV.includes(q.severity)) return 'severity'; tests.push((s) => SEV.indexOf(s.max_severity) >= SEV.indexOf(q.severity)); }
  if (q.reading) { if (!READINGS.includes(q.reading)) return 'reading'; tests.push((s) => s.actor?.assessment === q.reading); }
  if (q.rule) { if (!rules.some((r) => r.id === q.rule)) return 'rule'; tests.push(has(q.rule)); }
  if (q.group) { const g = table(rules).find((x) => x[0] === q.group); if (!g) return 'group'; tests.push(g[3]); }
  return (s) => tests.every((t) => t(s));
}

export const SOURCE_SORTS = {
  events: (a, b) => b.events - a.events,
  severity: (a, b) => SEV.indexOf(b.max_severity) - SEV.indexOf(a.max_severity) || ms(b.last_seen) - ms(a.last_seen),
  last_seen: (a, b) => ms(b.last_seen) - ms(a.last_seen),
  canary_touches: (a, b) => b.canary_invocations - a.canary_invocations,
};
export function sourcePage(list, { sort, window, offset, limit, asOf, cover, seen = '' }) {
  const all = [...list].sort((a, b) => SOURCE_SORTS[sort](a, b) || (a.source < b.source ? -1 : 1));
  const by = Object.fromEntries([...SEV, 'none'].map((k) => [k, all.filter((s) => (s.max_severity || 'none') === k).length]));
  const next = offset + limit < all.length ? Buffer.from(JSON.stringify({ s: 'sources', w: window, by: sort, ...(seen ? { seen } : {}), o: offset + limit, t: asOf })).toString('base64url') : '';
  return { as_of: asOf, by_severity: by, next_cursor: next, sort, total: all.length, window, sources: all.slice(offset, offset + limit), window_coverage: cover };
}

// ---- Evidence kept with a case ------------------------------------------------------------

// One entry per attached event. `inv.kept` holds the ids a copy was stored
// for; `inv.unkept` why one was not. A case opened before copies existed has
// neither.
export function evidenceOf(inv, isIndexed) {
  return inv.event_ids.map((id) => {
    const indexed = isIndexed(id);
    const k = inv.kept?.[id];
    if (k) return { event_id: id, state: k.altered ? 'altered' : 'kept', indexed, reason: k.altered ? 'hash_mismatch' : '', payload_sha256: id.repeat(2), bytes: 640, kept_at: k.at, searched_at: null };
    return { event_id: id, state: indexed ? 'indexed' : 'gone', indexed, reason: inv.unkept?.[id] || 'attached_before', payload_sha256: indexed ? id.repeat(2) : '', bytes: 0, kept_at: null, searched_at: indexed ? null : inv.created_at };
  });
}
export const evidenceCounts = (list) => {
  const n = (s) => list.filter((e) => e.state === s).length;
  return { kept_events: n('kept'), indexed_only_events: n('indexed'), gone_events: n('gone'), altered_events: n('altered') };
};

// Addresses the server leaves out of indicator files, as its headers say it.
export function excluded(events) {
  const why = (ip) => (/^127\.|^::1$/.test(ip) ? 'loopback' : /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^f[cd]/i.test(ip) ? 'private' : '');
  const by = new Map();
  let n = 0;
  for (const e of events) { const ip = String(e.source || ''); const w = why(ip); if (w) { n++; if (!by.has(w)) by.set(w, new Set()); by.get(w).add(ip); } }
  const parts = ['loopback', 'private'].filter((k) => by.has(k)).map((k) => `${k} ${by.get(k).size}`);
  return { keep: (e) => !why(String(e.source || '')), addresses: [...by.values()].reduce((m, s) => m + s.size, 0), events: n, reasons: parts.join(', ') || 'none' };
}
