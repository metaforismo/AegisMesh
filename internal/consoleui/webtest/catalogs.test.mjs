import { toCan } from '../static/assets/js/lib/perms.js';
// Pure logic and rendering for the decoy and honeytoken catalogs, the
// digest (lead sentences, figures, limits, Markdown export), the rule action
// indicator, the server inter-arrival histogram and the Overview's empty
// states. Screens render into the fake DOM with a stubbed API.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fakedom.mjs';

globalThis.document = createFakeDocument();
const C = await import('../static/assets/js/lib/catalogs.js');
const { default: decoys } = await import('../static/assets/js/screens/decoys.js');
const { default: honeytokens } = await import('../static/assets/js/screens/honeytokens.js');
const { default: rules } = await import('../static/assets/js/screens/rules.js');
const { default: digest, digestTitle } = await import('../static/assets/js/screens/digest.js');
const { roleAtLeast } = await import('../static/assets/js/lib/taxonomy.js');

const HOSTILE = '<img src=x onerror=alert(1)>‮|`x`';
const BOUNDS = { index: { events: 11, capacity: 50000, oldest: '2026-11-21T00:00:00Z', history: 'complete' }, scanned_events: 11, scan_limit: 8192, scan_truncated: false };
const DECOYS = [
  { id: 'ai-workspace', kind: 'mcp', listen: '127.0.0.1:8002', surface_families: ['mcp_environment'], rules: 0, tools: 5, fake_files: 2, honeytoken_ids: ['decoy-key'], events: 4, last_activity: '2026-11-22T10:00:00.000000000Z' },
  { id: 'ai-api', kind: 'http', listen: '127.0.0.1:8001', surface_families: ['litellm', 'openai_compatible'], rules: 9, tools: 0, fake_files: 0, honeytoken_ids: ['decoy-key', 'echo'], events: 8, last_activity: '' },
  { id: 'ssh', kind: 'ssh', listen: '127.0.0.1:2222', surface_families: ['ssh'], rules: 0, tools: 0, fake_files: 0, honeytoken_ids: [], events: 0, last_activity: '' },
  { id: 'odd', kind: 'http', listen: '', surface_families: ['someday'], rules: 'x', tools: -1, fake_files: null, honeytoken_ids: null, events: 'many', last_activity: 5 },
];
const TOKENS = [
  { id: 'unused', kind: 'credential', sensor_ids: [], hit_count: 0, last_hit: '', sources: [] },
  { id: 'decoy-key', kind: 'credential', sensor_ids: ['ai-api', 'ai-workspace'], hit_count: 2, last_hit: '2026-11-22T10:00:00Z', sources: ['192.0.2.4', HOSTILE] },
  { id: 'echo', kind: 'agent_canary', sensor_ids: ['ai-api'], hit_count: 1, last_hit: '2026-11-22T11:00:00Z', sources: ['192.0.2.5'] },
];
const DIGEST = {
  window: '24h', as_of: '2026-11-22T12:00:00.123456789Z',
  totals: { events: 9, interaction: 8, canary_invocation: 1, correlation_signal: 0, sources: 2, sensors_active: 2 },
  previous_totals: { events: 2, interaction: 2, canary_invocation: 0, correlation_signal: 0, sources: 1, sensors_active: 1 },
  new_sources: 1, returning_sources: 1, sessions_consistent_with_automation: 1,
  top_rules: [{ rule_id: 'MCP-001', title: `declared ${HOSTILE}`, severity: 'medium', events: 3 }, { rule_id: 'COR-008', title: 'replay', severity: '', events: 1 }],
  new_techniques: [{ framework: 'mitre-atlas', id: 'AML.T0055', name: 'Unsecured Credentials' }, { framework: 'mitre-attack', id: 'T1552', name: 'Unsecured Credentials' }, { framework: 'bogus', id: 'X', name: 'Y' }],
  honeytoken_hits: 1, agent_canary_hits: 0, open_investigations: null, dry_run_recommendations: 1,
  bounds: BOUNDS,
  limits: { interpretation: 'Retained observations, not incidents.', history: 'complete', scan_truncated: false, source_comparison: 'New means absent from the preceding sampled window, not first-ever seen.', investigations_available: false, recommendation_excluded: 2, recommendation_missing: 0, recommendation_cap: 20 },
};

function ctx(api, query = {}, role = 'analyst') {
  return { role, can: toCan(role), route: { query, params: {} }, signal: undefined, navigate() {}, rerender() {}, api };
}
const find = (root, pred) => root.querySelectorAll(pred);
const cls = (el) => String(el.getAttribute('class') || '').split(' ');

test('surface families: closed vocabulary with a shape each; unknown is "Other surface"', () => {
  assert.deepEqual(C.familyMeta('ollama'), { id: 'ollama', label: 'Ollama', shape: 'ai', ai: true });
  assert.equal(C.familyMeta('mcp_environment').shape, 'mcp');
  assert.equal(C.familyMeta('ssh').shape, 'proto');
  assert.equal(C.familyMeta('__proto__').label, 'Other surface');
  for (const m of Object.values(C.SURFACE_FAMILIES)) assert.ok(['ai', 'mcp', 'proto'].includes(m.shape));
});

test('decoys: summary, figures per kind, malformed fields never become numbers', () => {
  const s = C.decoySummary(DECOYS);
  assert.deepEqual(s, { decoys: 4, aiServices: 1, mcpEnvironments: 1, plantedIds: 2, events: 12, busiest: 8 });
  assert.equal(C.pretence(DECOYS[0]), 'An MCP workspace with 5 tools and 2 fake files');
  assert.match(C.pretence(DECOYS[1]), /^Answers like .*, with 9 fixed replies$/);
  assert.equal(C.pretence({ kind: 'ssh', surface_families: ['ssh'], rules: 'x' }), 'An SSH server');
  assert.equal(C.pretence({ kind: '<b>', surface_families: ['__proto__'] }), 'A service');
  const odd = C.normalizeDecoy(DECOYS[3]);
  assert.equal(odd.rules, null);
  assert.equal(odd.events, 0);
  assert.equal(odd.lastActivity, '');
  assert.deepEqual(odd.honeytokenIds, []);
});

test('catalog bounds note states scan, history and forwarded exclusion', () => {
  assert.match(C.catalogBoundsNote(BOUNDS, 'the last 24 hours'), /within the newest 11 indexed events\. Forwarded copies/);
  const t = C.catalogBoundsNote({ ...BOUNDS, scan_truncated: true, index: { ...BOUNDS.index, history: 'truncated' } });
  assert.match(t, /8,192-event scan limit was reached/);
  assert.match(t, /evicted older evidence/);
});

test('honeytokens: kinds, ranking by hits then recency, summary', () => {
  assert.equal(C.tokenKindMeta('agent_canary').rule, 'AGT-001');
  assert.equal(C.tokenKindMeta('credential').rule, 'HT-001');
  assert.equal(C.tokenKindMeta('constructor').label, 'Other marker');
  assert.deepEqual(C.rankTokens(TOKENS).map((t) => t.id), ['decoy-key', 'echo', 'unused']);
  assert.deepEqual(C.tokenSummary(TOKENS), { tokens: 3, credentials: 2, canaries: 1, withHits: 2, hits: 3, unplanted: 1 });
  for (const k of Object.values(C.TOKEN_KINDS)) assert.match(k.not, /not|cannot/);
});

test('rule action: observe only, can select an action, or not reported', () => {
  assert.equal(C.ruleActionMeta({ observe_only: true }).label, 'Observe only');
  assert.equal(C.ruleActionMeta({ observe_only: false }).key, 'act');
  assert.match(C.ruleActionMeta({ observe_only: false }).hint, /decoy’s own connection/);
  assert.equal(C.ruleActionMeta({}), null);
  assert.equal(C.ruleActionMeta({ observe_only: 'false' }), null);
});

test('server inter-arrival: labels from bounds; malformed falls back (null)', () => {
  const raw = [100, 1000, 10000, 60000, 300000, 1800000].map((lt_ms, i) => ({ lt_ms, count: i })).concat([{ lt_ms: null, count: 2 }]);
  const g = C.serverGapBins(raw);
  assert.deepEqual(g.bins.map((b) => b.label), ['< 100 ms', '0.1–1 s', '1–10 s', '10–60 s', '1–5 min', '5–30 min', '≥ 30 min']);
  assert.equal(g.gaps, 17);
  assert.equal(g.peak, 5);
  assert.equal(C.serverGapBins(null), null);
  assert.equal(C.serverGapBins([{ lt_ms: 100, count: 1 }, { lt_ms: 50, count: 0 }, { lt_ms: null, count: 0 }]), null, 'bounds must ascend');
  assert.equal(C.serverGapBins([{ lt_ms: 100, count: -1 }, { lt_ms: null, count: 0 }]), null);
  assert.equal(C.serverGapBins([{ lt_ms: 100, count: 1 }, { lt_ms: 200, count: 0 }]), null, 'the last bound is infinity');
  assert.equal(C.serverGapBins(raw.map((b) => ({ ...b, count: 0 }))).peak, -1);
});

test('event formats: the four documented formats; OTLP says file only', () => {
  assert.deepEqual(C.EVENT_FORMATS.map((f) => f.format), ['cef', 'syslog-rfc5424', 'otlp-json', 'ecs']);
  assert.match(C.EVENT_FORMATS.find((f) => f.format === 'otlp-json').hint, /File format only: AegisMesh sends nothing/);
  assert.ok(C.isEventFormat('ecs') && !C.isEventFormat('json'));
});

test('digest lead: neutral comparison, never invents numbers', () => {
  const text = C.digestLeadText(DIGEST);
  assert.match(text, /^In the last 24 hours the decoys recorded 9 events, 7 more than the 24 hours before\./);
  assert.match(text, /2 distinct sources: 1 not seen in the window before and 1 returning\./);
  assert.match(text, /1 session reads as automated \(a reading, not a verdict\)\./);
  assert.match(text, /A planted decoy credential came back on 1 event\./);
  assert.match(text, /The most cited rule was MCP-001/);
  assert.match(text, /3 related techniques were cited that the window before did not cite\./);
  assert.doesNotMatch(text, /worse|better|alarm|attack(ed)?\b/i);
  assert.equal(C.digestLeadText({ window: '7d', totals: {}, previous_totals: {} }), 'The server did not report an event count for this window.');
  assert.match(C.digestLeadText({ window: '7d', totals: { events: 0 }, previous_totals: { events: 3 } }), /no events in the last 7 days; the 7 days before held 3\./);
  assert.equal(C.normalizeDigestWindow('1h'), '24h');
});

test('digest figures, techniques and limits', () => {
  const f = C.digestFigures(DIGEST);
  assert.deepEqual(f.map((x) => x.change), ['+7', '+6', '+1', 'same', '+1', '+1']);
  assert.deepEqual(C.digestFigures({}).map((x) => x.change), Array(6).fill('—'));
  const g = C.groupTechniques(DIGEST.new_techniques);
  assert.deepEqual(g.map((x) => x.framework), ['mitre-attack', 'mitre-atlas'], 'fixed order; unknown frameworks dropped');
  const limits = C.digestLimits(DIGEST);
  assert.deepEqual(limits.map((l) => l.key), ['interpretation', 'source_comparison', 'history', 'scan', 'investigations', 'recommendations', 'delivery']);
  assert.equal(limits[0].text, DIGEST.limits.interpretation, 'verbatim');
  assert.ok(limits[0].verbatim && limits[1].verbatim);
  assert.match(limits.find((l) => l.key === 'recommendations').text, /2 forwarded or over-cap events were left out/);
  assert.match(limits.find((l) => l.key === 'delivery').text, /Nothing is scheduled, stored or sent/);
});

test('Markdown export fences every server string; controls and bidi removed', () => {
  assert.equal(C.mdFence('a`b'), '``a`b``');
  assert.equal(C.mdFence('`x'), '`` `x ``');
  assert.equal(C.mdFence('a|b'), '`a\\|b`');
  assert.equal(C.mdFence('a\nb‮c'), '`a b c`');
  const md = C.digestMarkdown(DIGEST, { asOfText: '2026-11-22 12:00:00 UTC' });
  assert.match(md, /^# AegisMesh digest: the last 24 hours\n/);
  assert.match(md, /\| Events \| 9 \| 2 \| \+7 \|/);
  assert.match(md, /1\. `MCP-001` `` declared <img src=x onerror=alert\(1\)> \\\|`x` `` \(Medium\): 3 events/);
  assert.match(md, /The most cited rule was `MCP-001`, `` declared <img/);
  assert.doesNotMatch(md, /‮/);
  assert.match(md, /- Open investigations: not available/);
  assert.match(md, /Interpretation: `Retained observations, not incidents\.`/);
  for (const line of md.split('\n')) assert.ok(!line.includes('<img') || line.includes('`'), 'hostile text only inside code spans');
});

const BUCKETS = Array.from({ length: 4 }, (_, i) => ({ start: new Date(Date.parse('2026-11-22T00:00:00Z') + i * 3600e3).toISOString(), interaction: i, canary_invocation: i === 2 ? 1 : 0, correlation_signal: 0 }));

test('decoys screen: one lane per decoy, what each pretends to be, what came back, what is down', async () => {
  const root = document.createElement('main');
  const api = {
    decoys: () => Promise.resolve({ decoys: [...DECOYS, { id: 'correlate', kind: 'correlation', events: 40 }], bounds: BOUNDS }),
    overview: () => Promise.resolve({ buckets: BUCKETS, by_sensor: [{ sensor_id: 'ai-api', kind: 'http', events: 8, buckets: BUCKETS }] }),
    sensors: () => Promise.resolve({ sensors: [{ id: 'ai-api', state: 'failed' }] }),
    honeytokens: () => Promise.resolve({ honeytokens: TOKENS, bounds: BOUNDS }),
  };
  await decoys.render(root, ctx(api, { window: '7d' }));
  const text = root.textContent;
  const lanes = find(root, (e) => cls(e).includes('dlane'));
  assert.equal(lanes.length, 4, 'the correlation engine is not a decoy');
  assert.match(find(root, (e) => e.tagName === 'h1')[0].textContent, /decoys were touched in the last 7 days$/);
  assert.match(text, /No model runs/);
  const ai = lanes.find((l) => /ai-api/.test(l.textContent));
  assert.match(ai.textContent, /Answers like/);
  assert.match(ai.textContent, /Failed to start/);
  assert.match(ai.textContent, /decoy-keycame back/);
  assert.equal(find(ai, (e) => cls(e).includes('dlane__canary')).length, 1, 'a diamond where a canary was touched');
  const links = find(root, (e) => e.tagName === 'a').map((a) => a.getAttribute('href'));
  assert.ok(links.some((l) => l.startsWith('#/events?sensor=ai-api&since=')));
  assert.ok(links.includes('#/honeytokens?t=decoy-key'));
  assert.match(text, /within the newest 11 indexed events/);
  // Only the catalog is required.
  const bare = document.createElement('main');
  await decoys.render(bare, ctx({ decoys: () => Promise.resolve({ decoys: DECOYS, bounds: BOUNDS }), overview: () => Promise.reject(new Error('x')) }));
  assert.equal(find(bare, (e) => cls(e).includes('dlane')).length, 4);
});

test('decoys screen: empty catalog explains how to scaffold', async () => {
  const root = document.createElement('main');
  await decoys.render(root, ctx({ decoys: () => Promise.resolve({ decoys: [], bounds: BOUNDS }) }));
  assert.match(root.textContent, /No decoys configured/);
  assert.match(root.textContent, /aegismesh init --profile ai-decoy --dir \.\/ai-lab/);
});

test('honeytokens screen: values never shown, sources stay evidence text, empty state mints', async () => {
  const root = document.createElement('main');
  await honeytokens.render(root, ctx({ honeytokens: () => Promise.resolve({ honeytokens: TOKENS, bounds: BOUNDS }) }, { t: 'echo' }));
  assert.match(root.textContent, /Values are never shown/);
  assert.match(find(root, (e) => e.tagName === 'h1')[0].textContent, /^2 of 3 tokens came back in the last 24 hours$/);
  const ev = find(root, (e) => cls(e).includes('evidence'));
  // Its right-to-left override is drawn as a labelled token, not applied.
  assert.ok(ev.some((e) => e.getAttribute('title') === HOSTILE && HOSTILE.replace('\u202e', 'RLO').startsWith(e.textContent.replace(/…$/, ''))), 'the hostile source stays text in an evidence span (full value in the peek)');
  assert.ok(find(root, (e) => cls(e).includes('evidence__ctl')).some((e) => e.textContent === 'RLO'), 'the bidi override is visible');
  assert.equal(find(root, (e) => e.tagName === 'img').length, 0);
  const rows = find(root, (e) => e.getAttribute('data-token'));
  assert.deepEqual(rows.map((r) => r.getAttribute('data-token')), ['decoy-key', 'echo', 'unused']);
  assert.ok(cls(rows[1]).includes('is-focus'));
  assert.match(rows[0].textContent, /Came back twice/);
  assert.match(rows[2].textContent, /Not found inline.*Still waiting/);
  const empty = document.createElement('main');
  await honeytokens.render(empty, ctx({ honeytokens: () => Promise.resolve({ honeytokens: [], bounds: BOUNDS }) }));
  assert.match(empty.textContent, /aegismesh honeytoken new --kind credential --format openai --id planted-key/);
  assert.match(empty.textContent, /Never use a real credential/);
});

test('rules screen: fired, quiet and off apart; without counts it does not say which fired', async () => {
  const RULES = [
    { id: 'A-1', family: 'detection', title: 'Loud', severity: 'low', enabled: true, observe_only: true, description: 'a', guidance: 'look', frameworks: [] },
    { id: 'B-2', family: 'detection', title: 'Silent', severity: 'high', enabled: true, observe_only: false },
    { id: 'C-3', family: 'correlation', title: 'Off', severity: '', enabled: false, observe_only: true },
  ];
  const root = document.createElement('main');
  await rules.render(root, ctx({ rules: async () => ({ rules: RULES }), overview: async () => ({ top_rules: [{ rule_id: 'A-1', events: 7 }] }) }));
  assert.equal(find(root, (e) => e.tagName === 'h1')[0].textContent, '1 of 3 rules fired in the last 7 days');
  const groups = find(root, (e) => e.tagName === 'section').map((g) => [g.getAttribute('aria-label'), find(g, (e) => e.getAttribute('data-rule')).map((r) => r.getAttribute('data-rule'))]);
  assert.deepEqual(groups, [['Fired', ['A-1']], ['Quiet', ['B-2']], ['Switched off', ['C-3']]]);
  assert.match(root.textContent, /not a claim of coverage or compliance/);
  assert.match(root.textContent, /Observe only/);
  const bare = document.createElement('main');
  await rules.render(bare, ctx({ rules: async () => ({ rules: RULES }), overview: async () => { throw new Error('x'); } }));
  assert.equal(find(bare, (e) => e.tagName === 'h1')[0].textContent, '2 of 3 rules are on');
  assert.doesNotMatch(bare.textContent, /Quiet/);
  assert.match(bare.textContent, /did not say which fired/);
});

test('digest: a window before that is not held in full is never compared with', () => {
  assert.equal(C.digestCoverage(DIGEST).comparable, true);
  const cut = { ...DIGEST, bounds: { ...BOUNDS, scan_truncated: true }, limits: { ...DIGEST.limits, scan_truncated: true } };
  const c = C.digestCoverage(cut);
  assert.equal(c.comparable, false);
  assert.match(c.why, /^Not compared: the day before/);
  assert.deepEqual(C.digestFigures(cut).map((f) => [f.previous, f.change]), Array(6).fill([null, '—']));
  const text = C.digestLeadText(cut);
  assert.match(text, /recorded 9 events\. 2 distinct sources\./);
  assert.doesNotMatch(text, /before|returning/);
  const md = C.digestMarkdown(cut);
  assert.match(md, /Not compared: the day before is no longer held in full\./);
  assert.doesNotMatch(md, /New sources|AML\.T0055/);
  // A truncated index that still reaches back over both windows is whole.
  const old = { ...DIGEST, bounds: { ...BOUNDS, index: { ...BOUNDS.index, history: 'truncated', oldest: '2026-11-10T00:00:00Z' } }, limits: { ...DIGEST.limits, history: 'truncated' } };
  assert.equal(C.digestCoverage(old).comparable, true);
  assert.equal(C.digestCoverage({ ...old, window: '7d' }).comparable, false);
  assert.equal(digestTitle(cut, '24h'), '9 events in the last 24 hours');
  assert.equal(digestTitle({ ...cut, previous_totals: { events: 0 } }, '24h'), 'At least 9 events in the last 24 hours', 'the scan did not even reach past this window');
});

test('digest screen: one page with the answer first, limits verbatim, figures link to their views', async () => {
  const root = document.createElement('main');
  await digest.render(root, ctx({ digest: (w) => Promise.resolve({ ...DIGEST, window: w, bounds: { ...BOUNDS, index: { ...BOUNDS.index, history: 'complete' } } }) }, { window: '7d' }));
  const text = root.textContent;
  assert.match(find(root, (e) => e.tagName === 'h1')[0].textContent, /^9 events in the last 7 days, about five times the week before$/);
  assert.match(text, /Retained observations, not incidents\./);
  assert.match(text, /open investigations: not available/);
  assert.match(text, /proposed, not executed/);
  assert.match(text, /1event sent a planted credential back/);
  assert.equal(find(root, (e) => e.tagName === 'img').length, 0, 'the hostile title stays text');
  const links = find(root, (e) => e.tagName === 'a').map((a) => a.getAttribute('href'));
  assert.ok(links.some((l) => l.startsWith('#/events?rule=MCP-001&since=')));
  assert.ok(links.includes('#/honeytokens?window=7d'));
  assert.ok(find(root, (e) => e.tagName === 'button').some((b) => /Copy as Markdown/.test(b.textContent)));
  const quiet = document.createElement('main');
  await digest.render(quiet, ctx({ digest: () => Promise.resolve({ ...DIGEST, totals: { events: 0 } }) }));
  assert.match(quiet.textContent, /No events in the last 24 hours/);
  assert.match(quiet.textContent, /Still open/, 'open work does not wait for events');
});
