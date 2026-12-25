// What a third operator can act on, in the mock (contract r12, third part):
// a visit in which the kind of client changed, a visit that made a campaign's
// steps on its way, exports that say which of two things they hold, events
// and signals counted apart, and the severity of the console's own signals.
// Shapes follow docs/architecture/console-api.md. Synthetic data only.

import { stepShape, actorOf } from './mock-insight.mjs';
import { paceOf } from './mock-analysis.mjs';

const ms = (t) => Date.parse(t);
const iso = (n) => new Date(n).toISOString();
const isSignal = (e) => e.classification === 'correlation_signal';

// ---- The severity of a correlation rule ----------------------------------------------

export const SIGNAL_SEVERITY = Object.freeze({ 'COR-001': 'high', 'COR-003': 'medium', 'COR-005': 'low', 'COR-006': 'low', 'COR-007': 'medium', 'COR-008': 'critical', 'CR-MULTI-SENSOR': 'low', 'CR-CANARY-AFTER-SCAN': 'medium' });

// ---- A visit in parts ----------------------------------------------------------------

const MAX_PARTS = 8;
const MIN_READ = 8;

// Where the client names itself differently from the one before. An event
// that names none belongs to the part it falls into.
function clientParts(events) {
  const parts = [];
  for (const e of events) {
    const named = isSignal(e) ? '' : e._client || '';
    const cur = parts.at(-1);
    if (!cur || (named && cur.client && named !== cur.client)) { if (cur || !isSignal(e)) parts.push({ client: named, events: [e] }); continue; }
    if (named) cur.client = named;
    cur.events.push(e);
  }
  return parts;
}
export const clientChanges = (session) => Math.max(0, clientParts(session._events).length - 1);

export function partsOf(session) {
  const all = clientParts(session._events);
  if (all.length < 2) return { parts: [], parts_truncated: false };
  let before = 0;
  const parts = all.map((p) => {
    const own = p.events.filter((e) => !isSignal(e));
    const start = ms(own[0].time);
    const gap = before ? start - before : null;
    before = ms(own.at(-1).time);
    const a = own.length >= MIN_READ ? actorOf({ ...session, _events: p.events }) : null;
    return { client: p.client, first_seen: own[0].time, last_seen: own.at(-1).time, gap_before_ms: gap, cadence: paceOf(own), reading: a ? { assessment: a.assessment, summary: a.summary, basis: a.basis, mixed: false } : null };
  });
  return { parts: parts.slice(0, MAX_PARTS), parts_truncated: parts.length > MAX_PARTS };
}

export const namedClients = (session) => [...new Set(session._events.map((e) => e._client).filter(Boolean))].sort();
const kinds = (n) => ` The visit named ${n} kinds of client, so this reading and the pace mix them; each part is listed apart.`;
export function mixedActor(actor, session) {
  if (!actor) return actor;
  const mixed = clientChanges(session) > 0;
  return { ...actor, mixed, summary: mixed ? actor.summary + kinds(namedClients(session).length) : actor.summary };
}

// ---- The steps of a campaign inside a visit ----------------------------------------------

// `campaigns` as the mock derives them: the first four steps define one.
const DEFINING = 4;
export function containedIn(session, campaigns, ownId) {
  const marks = [];
  for (const e of session._events) {
    const shape = stepShape(e);
    if (shape && marks.at(-1)?.shape !== shape) marks.push({ shape, time: e.time });
  }
  const out = [];
  for (const c of campaigns) {
    if (c.id === ownId) continue;
    const steps = c._defining || c._steps.slice(0, DEFINING).map((s) => s.shape);
    const at = marks.findIndex((_, i) => steps.every((s, j) => marks[i + j]?.shape === s));
    if (at >= 0) out.push({ id: c.id, steps: steps.length, source_count: c.source_count, first_seen: marks[at].time });
  }
  return out.sort((a, b) => ms(a.first_seen) - ms(b.first_seen)).slice(0, 8);
}

// ---- Events and signals apart ------------------------------------------------------------

export function tallyOf(events) {
  const tool = events.filter(isSignal).length;
  return { visitor_events: events.length - tool, tool_signals: tool };
}
const n = (k, one) => `${k} ${one}${k === 1 ? '' : 's'}`;
export function countText(events) {
  const t = tallyOf(events);
  return t.tool_signals ? `${n(t.visitor_events, 'event')} and ${n(t.tool_signals, 'signal')} of AegisMesh` : n(events.length, 'event');
}
export function openedNote(kind, d, all, attached) {
  const tail = `${countText(attached)} attached, newest ${kind === 'campaign' ? 'per session ' : ''}first, limit 200.`;
  return kind === 'campaign'
    ? `Opened from campaign ${d.id}. Basis: ${(d.basis || []).join(', ')}. ${d.session_count} sessions from ${d.source_count} sources, ${countText(all)} in the retained sample; ${tail}\n\nCaveats:\n- Shared behaviour does not prove a shared operator.`
    : `Opened from session ${d.id} (source ${d.source}). ${countText(all)} between ${d.first_seen} and ${d.last_seen} on sensors ${d.sensors.join(', ')}; ${tail} That is an observation from timing and rule predicates, not attribution.`;
}

const READINGS = ['likely_automated', 'possibly_ai_agent', 'likely_human', 'inconclusive'];
export const readingCounts = (sessions) => Object.fromEntries(READINGS.map((r) => [r, sessions.filter((s) => s.actor?.assessment === r).length]));
export function severitiesOf(events) {
  const out = Object.fromEntries(['info', 'low', 'medium', 'high', 'critical', 'none'].map((k) => [k, 0]));
  for (const e of events) if (isSignal(e)) out[e.severity || 'none']++;
  return out;
}

// ---- Exports that say what they hold -----------------------------------------------------

const EVENT_EXT = { cef: 'cef.log', 'syslog-rfc5424': 'syslog-rfc5424.log', 'otlp-json': 'otlp-json.json', ecs: 'ecs.ndjson' };
const ADDRESS_EXT = { txt: '.txt', csv: '.csv', stix: '-stix.json' };
const ONE = { session: 'one-visit', source: 'one-address', investigation: 'one-case', campaign: 'one-campaign' };
export function exportNaming({ kind, window = '', filters = {}, include = '' }) {
  const words = ['severity', 'reading', 'rule', 'group'].filter((k) => filters[k]).map((k) => `${k}-${filters[k].toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`);
  const name = ONE[kind] || ['last', window, ...words, words.length ? include : ''].filter(Boolean).join('-');
  return { events: (f) => `aegismesh-events-${name}-${EVENT_EXT[f]}`, addresses: (f) => `aegismesh-addresses-${name}${ADDRESS_EXT[f]}` };
}
export const scopeText = (window, said, include) => (!said ? `the last ${window}` : include === 'visitors' ? `every event of the last ${window} of the visitors who had a visit with ${said}` : `only the visits of the last ${window} with ${said}`);
export function namedPlan(plan, { name, include, onlyRemembered, partly }) {
  const files = (part, of) => ({ ...part, files: part.files.map((f) => ({ ...f, name: of(f.format) })) });
  return { ...plan, include, events: files(plan.events, name.events), addresses: { ...files(plan.addresses, name.addresses), only_remembered: onlyRemembered, partly_remembered: partly } };
}

// ---- An address that never came --------------------------------------------------------------

export function neverCame(key, memory) {
  const since = memory && memory.status.state !== 'off' && /^[0-9.]+$|:/.test(key) ? memory.status.complete_since : null;
  const at = since ? iso(ms(since)) : null;
  return {
    error: { code: 'not_found', message: at ? `this address was not seen since ${at.slice(0, 16).replace('T', ' ')} UTC; every address that came after that is remembered` : 'source is neither indexed nor remembered; it may have come before what is kept' },
    not_seen_since: at,
  };
}

// ---- The visit that shows both -----------------------------------------------------------------

// A scanner, 6.5 minutes of nothing, then an agent framework that takes the
// opening of a campaign several other addresses took.
export function mixedVisit(now, opening) {
  const out = [];
  let t = now - 95 * 60e3;
  const scan = ['/', '/robots.txt', '/.git/config', '/wp-login.php', '/admin', '/login', '/backup.zip', '/server-status', '/.env', '/api'];
  scan.forEach((path, i) => { t += 560 + ((i * 41) % 7) * 35; out.push({ label: `mixed-a${i}`, t, sensor: 'web', summary: `GET ${path}`, rules: path === '/.git/config' ? ['SCAN-004'] : [], client: 'scanner' }); });
  t += 389e3;
  const rest = [...opening, ['ai-ollama', 'POST /api/generate model=llama3 num_predict=1 prompt="hi" → 200', ['LLM-001', 'LLM-002']], ['ai-litellm', 'GET /key/info → 200', ['LLM-001']],
    ['ai-litellm', 'POST /v1/chat/completions Authorization: Bearer [honeytoken:planted-key] max_tokens=1 → 200', ['HT-001', 'LLM-001', 'LLM-002'], ['planted-key']],
    ['ai-litellm', 'GET /diagnostics/echo?m=[agent-marker:diagnostic-echo] → 200', ['AGT-001', 'LLM-001'], ['diagnostic-echo']]];
  rest.forEach(([sensor, summary, rules, tokens], i) => { t += 1800 + ((i * 53) % 7) * 260; out.push({ label: `mixed-b${i}`, t, sensor, summary, rules, tokens, client: 'langchain' }); });
  out.push({ label: 'mixed-cor8', t: t + 4, sensor: 'sig', summary: 'COR-008: decoy credential presented on ai-litellm after contact on ai-ollama', rules: ['COR-008'], signal: true });
  return out;
}

// What the sensor stored of one request, in the fields the console reads.
const AGENTS = { scanner: 'Mozilla/5.0 (compatible; Nmap Scripting Engine)', langchain: 'langchain/0.3.7' };
export function sentFields(e) {
  if (isSignal(e)) return {};
  const s = String(e.summary || '');
  if (e.sensor?.kind === 'http') {
    const prompt = /prompt="([^"]*)"/.exec(s)?.[1];
    const model = /model=(\S+)/.exec(s)?.[1];
    return { user_agent: AGENTS[e._client] || 'Mozilla/5.0 (synthetic)', ...(prompt ? { body_preview: JSON.stringify({ model, prompt, options: { num_predict: 1 } }) } : /chat\/completions/.test(s) ? { body_preview: JSON.stringify({ model: model || 'synthetic', messages: [{ role: 'user', content: 'hi' }], max_tokens: 1 }) } : {}) };
  }
  const call = /^tools\/call (\S+)(?: (\w+)="([^"]*)")?/.exec(s);
  if (e.sensor?.kind === 'mcp' && call) { const args = JSON.stringify(call[2] ? { [call[2]]: call[3] } : {}); return { method: 'tools/call', tool_name: call[1], args_preview: args, args_length: args.length }; }
  return {};
}
