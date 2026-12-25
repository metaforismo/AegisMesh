#!/usr/bin/env node
// Writes site/index.html from page.html (the words) and visits.json (the
// seeded visits the page draws). Node >= 20, no packages, no network.
//
//   node scripts/landing-page/build.mjs            write site/index.html
//
// Edit page.html, never site/index.html: webtest/site.test.mjs fails when the
// page is not what this script writes. The drawings use the console's own
// geometry (lib/track.js), so a change there also means running this again.
//
// When internal/demoseed changes, take the visits again from a demo you have
// just started (sessions leave the 7-day window within minutes):
//
//   ./bin/aegismesh demo --console --seed small
//   AEGISMESH_TOKEN=<token it printed> node scripts/landing-page/build.mjs --refresh http://127.0.0.1:<port>
//
// The build then stops at every claim the new visits no longer support: correct
// page.html or landing.css, then checkProse below, and run it again. Retake the
// console captures too (site/CREDITS.md). --refresh is for a person at a desk:
// CI never runs it.

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  markPath, trackDash, trackTone, trackTexture, trackWeight, campaignLayout, fieldLayout, laneRipples, strokeOf,
} from '../../internal/consoleui/static/assets/js/lib/track.js';

const file = (p) => fileURLToPath(new URL(p, import.meta.url));
const DATA = file('visits.json');
const PAGE = file('../../site/index.html');
const SOURCE = '203.0.113.226';

const n1 = (n) => String(Math.round(n * 10) / 10);
const pc = (n) => `${Math.round(n * 100) / 100}%`;
const count = (n) => n.toLocaleString('en-US');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
const KIND = { interaction: 'use', canary_invocation: 'canary', correlation_signal: 'link' };
const READS = { possibly_ai_agent: 'Possible AI agent', likely_automated: 'Automated', inconclusive: 'Inconclusive', likely_human: 'A person' };
const SURFACES = ['http', 'mcp', 'ssh', 'tcp'];
const DAY = 86400;

export const load = () => JSON.parse(readFileSync(DATA, 'utf8'));

// ---- What the sentences claim ----------------------------------------------------

// page.html spells these out in words, and landing.css places labels by them. A
// mismatch means they are wrong for these visits, so nothing is written until
// someone has corrected the words, or the CSS, and this list.
export function checkProse({ visit, route, week }) {
  const steps = visit.events.filter((e) => e.class !== 'correlation_signal');
  const reads = (r) => route.filter((v) => v.reading === r).length;
  const severe = (s) => week.visits.filter((v) => v.severity === s).length;
  const asked = route.filter((v) => v.rules.includes('AGT-001'));
  const claims = [
    ['the visitor', visit.source, SOURCE],
    ['its worst severity', visit.severity, 'critical'],
    ['its reading', visit.reading, 'possibly_ai_agent'],
    ['steps', steps.length, 11],
    ['steps and rule links together', visit.events.length, 15],
    ['steps on the AI service', steps.filter((e) => e.sensor === 'demo-http').length, 5],
    ['signals seen', visit.signals.filter((s) => s.present).map((s) => s.code).sort().join(' '), 'agent_canary_followed honeytoken_replayed human_think_time multi_surface_sweep sdk_client_family'],
    ['signals looked for and not seen', visit.signals.filter((s) => !s.present).map((s) => s.code).sort().join(' '), 'adaptive_after_error browser_client_family fast_or_steady_run many_credentials_tried regular_cadence sub_second_bursts tool_call_chaining typo_corrections'],
    ['signals checked', visit.signals.length, 13],
    ['what the reading rests on', visit.basis.join(' '), 'agent_canary_followed'],
    ['visits on the route', route.length, 17],
    ['sources on the route', new Set(route.map((v) => v.source)).size, 16],
    ['visits that share the first nine steps', route.filter((v) => v.marks.slice(0, 9).every(([i], k) => i === k)).length, 17],
    ['visits that came back with the key', route.filter((v) => v.rules.includes('HT-001')).length, 12],
    ['visits that asked for the planted address', asked.length, 7],
    ['of those, read as a possible AI agent', asked.filter((v) => v.reading === 'possibly_ai_agent').length, reads('possibly_ai_agent')],
    ['visits in the week', week.visits.length, 125],
    ['critical visits in the week', severe('critical'), 18],
    ['high visits in the week', severe('high'), 42],
    ['medium visits in the week', severe('medium'), 2],
    ['visits left out of a drawing of the week', Object.values(FIELDS).map((f) => layoutWeek(week, f)).reduce((n, L) => n + week.visits.length - L.tracks.length, 0), 0],
    ['visits long enough for a tail (not drawn)', layoutWeek(week, { ...FIELDS.wide, width: 1200 }).tracks.filter((t) => t.long).length, 0],
    ['drawings of the week that name the visitor', Object.values(FIELDS).filter((f) => layoutWeek(week, f).tracks.some((t) => t.label && t.session.id === visit.id)).length, 2],
    // Labels are HTML placed by landing.css (the page allows no inline style).
    ['where landing.css puts the step labels', stretched(steps).map(pc).join(' '), '0% 5.41% 10.82% 17.7% 33.87% 51.32% 65.58% 70.99% 76.67% 94.59% 100%'],
  ];
  return claims.filter(([, got, said]) => got !== said).map(([what, got, said]) => `${what}: the page says ${said}, the visits say ${got}`);
}

// ---- The visit, left to right ----------------------------------------------------

const VISIT_DASH = (w) => trackDash('agent', w);

function track(steps, X, [a, b], height, weight, cls, r) {
  const dash = VISIT_DASH(weight);
  const q = 12;
  const lane = (s) => (s.sensor === 'demo-http' ? a : b);
  const run = (x1, x2, y, dx = 0) => `<line class="ln" x1="${pc(x1)}" x2="${pc(x2)}" y1="${y}" y2="${y}"${dx ? ` transform="translate(${dx})"` : ''} stroke-dasharray="${dash}"/>`;
  const turn = (x, from, to) => {
    const s = to > from ? 1 : -1;
    return `<svg x="${pc(x)}" overflow="visible"><path class="ln" d="M${-q} ${from}Q0 ${from} 0 ${from + q * s}V${to - q * s}Q0 ${to} ${q} ${to}" stroke-dasharray="${dash}"/></svg>`;
  };
  const down = (X[2] + X[3]) / 2;
  const up = (X[8] + X[9]) / 2;
  let o = run(X[0], X[2], a) + run(X[2], down, a, -q) + turn(down, a, b);
  o += run(down, X[3], b, q) + run(X[3], X[8], b) + run(X[8], up, b, -q) + turn(up, b, a);
  o += run(up, X[9], a, q) + run(X[9], X[10], a);
  steps.forEach((s, i) => {
    o += `<svg x="${pc(X[i])}" y="${lane(s)}" overflow="visible"><circle class="ring" r="${r + 5}"/><path class="mk mk--${KIND[s.class]}" d="${markPath(s.class, 0, 0, r)}"/><text class="n" y="${r + 21}" x="0" text-anchor="middle">${i + 1}</text></svg>`;
  });
  return `<svg class="visit__svg ${cls}" width="100%" stroke-width="${weight}" height="${height}" aria-hidden="true" focusable="false">${o}</svg>`;
}

// Pauses under 1.8 s are drawn as 1.8 s, or the first and last steps collide.
function stretched(steps) {
  const gaps = steps.map((s, i) => (i ? Math.max(1800, s.at_ms - steps[i - 1].at_ms) : 0));
  const total = gaps.reduce((x, y) => x + y, 0);
  let at = 0;
  return gaps.map((g) => (at += g) / total * 100);
}

// ---- The visit, top to bottom ----------------------------------------------------

// {{rail KIND LANE [N] [end]}}: one row's piece of the upright track.
function rail(kind, lane, n, last) {
  const X = ['25%', '75%'];
  const dash = VISIT_DASH(5);
  const x = X[lane];
  const run = (at, y1, y2) => `<line class="ln" x1="${at}" x2="${at}" y1="${y1}" y2="${y2}" stroke-dasharray="${dash}"/>`;
  const bend = (from, to, cls) => {
    const s = to > from ? 1 : -1;
    return `<path class="ln ${cls}" d="M${from} 0V14Q${from} 26 ${from + 12 * s} 26H${to - 12 * s}Q${to} 26 ${to} 38V44" stroke-dasharray="${dash}"/>`;
  };
  const turn = (from, to) => bend([47, 141][from], [47, 141][to], 'wide') + bend([19, 57][from], [19, 57][to], 'slim') + run(X[to], 44, '100%');
  const svg = (body, cls = '') => `<svg class="rail${cls}" stroke-width="5" height="100%" aria-hidden="true" focusable="false">${body}</svg>`;
  if (kind === 'start') return '';
  if (kind === 'on') return svg(run(x, 0, '100%'));
  if (kind === 'noted') return svg(run(x, 0, '100%'), ' rail--noted');
  if (kind === 'down') return svg(turn(0, 1));
  if (kind === 'up') return svg(turn(1, 0));
  const cls = kind === 'canary' ? 'canary_invocation' : 'interaction';
  return svg(`${run(x, n === '1' ? 20 : 0, last ? 20 : '100%')}<svg x="${x}" y="20" overflow="visible"><circle class="ring" r="14"/><path class="mk mk--${kind}" d="${markPath(cls, 0, 0, 9)}"/></svg>`);
}

const LINK = '<span class="sev sev--link"><svg viewBox="0 0 14 14" width="14" height="14" aria-hidden="true"><path class="mk mk--link" d="M7 1.4L13 12L1 12z"/></svg><span>Linked</span></span>';
const severity = (s) => `<span class="sev sev--${s}"><i></i><i></i><i></i><i></i><i></i><span>${s[0].toUpperCase() + s.slice(1)}</span></span>`;

// ---- Many visits, one route --------------------------------------------------------

function drawRoute(route) {
  const sessions = route.map((v) => ({
    id: v.id, source: v.source, max_severity: v.severity, actor: { assessment: v.reading },
    step_marks: v.marks.map(([index, offset_ms]) => ({ index, offset_ms })),
  }));
  const L = campaignLayout({ sessions, steps: Array.from({ length: 11 }) }, { width: 1000, rowHeight: 28, top: 0, padRight: 14 });
  const x = (v) => pc(v / 10);
  let o = '';
  for (const s of L.strands) o += `<line class="strand" x1="${x(s.x1)}" y1="${n1(s.y1)}" x2="${x(s.x2)}" y2="${n1(s.y2)}"/>`;
  L.rows.forEach((row, i) => {
    const weight = trackWeight(row.session.max_severity) * (i ? 0.75 : 1.3);
    const dash = trackDash(trackTexture(row.session), weight);
    o += `<line class="ln ln--${trackTone(row.session.max_severity)}" x1="${x(row.marks[0].x)}" x2="${x(row.marks.at(-1).x)}" y1="${row.y}" y2="${row.y}" stroke-width="${n1(weight)}"${dash ? ` stroke-dasharray="${dash}"` : ''}/>`;
    for (const m of row.marks) o += `<use href="#m-${m.index >= 5 && m.index <= 8 ? 'canary' : 'use'}" x="${x(m.x)}" y="${row.y}"/>`;
  });
  return `<svg class="route__svg" width="100%" height="${L.height}" aria-hidden="true" focusable="false">${o}</svg>`;
}

// ---- A week ------------------------------------------------------------------------

// The console's Field, from the same layout: a stroke per lane a visit
// touched, stacked around the lane's middle. The page has no script, so there
// are two drawings, each packed for the narrowest plot it is shown at; x is a
// percentage and everything else is in pixels.
const TONES = ['quiet', 'medium', 'high', 'critical'];
const FIELDS = {
  wide: { width: 688, laneHeight: 108, inset: 0, scale: 1, labels: 9 },
  narrow: { width: 343, laneHeight: 92, inset: 20, scale: 0.75, labels: 3 },
};

export function layoutWeek({ now_s: now, visits, events }, { width, ...options }) {
  const start = (now - 7 * DAY) * 1000;
  const end = now * 1000;
  const size = 3 * 3600e3;
  const L = fieldLayout({
    ...options, width, start, end, padRight: 0,
    labelWidth: (v) => Math.min(22, v.source.length) * 7.3 + 12,
    lanes: SURFACES.map((kind) => ({
      key: kind, kind, by: 'surface',
      buckets: events[kind].map((n, i) => ({ start: start + i * size, interaction: n })),
    })),
    sessions: visits.map((v) => ({
      id: v.id, source: v.source, first_seen: v.start_s * 1000, last_seen: (v.start_s + v.lasts_s) * 1000,
      max_severity: v.severity, sensor_kinds: v.surfaces, actor: { assessment: v.reading }, rule_ids: v.rules,
      campaign_id: v.campaign, event_count: v.events, classification_counts: { canary_invocation: v.canary, correlation_signal: v.links },
    })),
  });
  return { ...L, bands: laneRipples(L.lanes, { start, end, x: L.x, size }) };
}

const strokes = () => Object.entries({ v: 1, w: 0.75 }).flatMap(([id, scale]) => TONES.map((tone) => {
  const [w, h] = strokeOf(tone, scale);
  return `<symbol id="${id}-${tone}" overflow="visible"><path class="stroke stroke--${tone}" d="M${n1(-w / 2)} ${n1(-h / 2)}h${w}v${h}h${-w}z"/></symbol>`;
})).join('');

function drawWeek(week, mine, name) {
  const L = layoutWeek(week, FIELDS[name]);
  const width = FIELDS[name].width;
  const x = (v) => pc(v / width * 100);
  const use = name === 'wide' ? 'v' : 'w';
  let o = '';
  for (let day = 1; day < 7; day++) o += `<line class="day" x1="${pc(day / 7 * 100)}" x2="${pc(day / 7 * 100)}" y1="${L.top}" y2="${L.height}"/>`;
  o += `<svg width="100%" height="${L.height}" overflow="visible" viewBox="0 0 ${width} ${L.height}" preserveAspectRatio="none"><path class="events" d="${L.bands.flat().map((b) => `M${b.x} ${b.y}h${b.w}v${b.h}h${n1(-b.w)}z`).join('')}"/></svg>`;
  const back = L.tracks.map((t) => t.rails.map((r) => `<use href="#${use}-${t.tone}" x="${x(t.x1)}" y="${r.y}"/>`).join('')).join('');
  // Only named visits show what joins their decoys, as in the console.
  const named = L.tracks.filter((t) => t.label).map((t) => {
    const right = t.label.x < t.x1 - 2;
    const w = Math.ceil(t.label.w);
    return `<g class="named${t.session.id === mine ? ' me' : ''}"><line class="upright ln--${t.tone}" x1="${x(t.x1)}" x2="${x(t.x1)}" y1="${t.upright.y1}" y2="${t.upright.y2}"/>`
      + (t.mark ? `<use href="#m-canary" x="${x(t.x1)}" y="${t.mark.y}"/>` : '')
      + `<foreignObject x="${x(t.x1)}" y="0" width="${w}" height="20" transform="translate(${right ? 1 - w : -1})"><p class="${right ? 'name name--left' : 'name'}"><span class="ev">${esc(t.session.source)}</span></p></foreignObject></g>`;
  });
  return `<svg class="week__svg week__svg--${name}" width="100%" height="${L.height}" aria-hidden="true" focusable="false">${o}${named.join('')}${back}</svg>`;
}

// ---- The page ----------------------------------------------------------------------

export function render(data = load()) {
  const { visit, route, week } = data;
  const wrong = checkProse(data);
  if (wrong.length) throw new Error(`page.html no longer matches visits.json:\n  ${wrong.join('\n  ')}`);
  const steps = visit.events.filter((e) => e.class !== 'correlation_signal');
  const seconds = (ms) => (ms / 1000).toFixed(1);
  const values = {
    source: visit.source,
    seconds: seconds(steps.at(-1).at_ms),
    hero_wide: track(steps, stretched(steps), [150, 262], 500, 6, 'visit__svg--wide', 9),
    hero_narrow: track(steps, steps.map((_, i) => i * 10), [134, 226], 330, 4, 'visit__svg--narrow', 6),
    route: drawRoute(route),
    route_names: route.map((v) => `<li><span class="ev">${esc(v.source)}</span></li>`).join(''),
    route_reads: route.map((v) => `<li>${READS[v.reading]}</li>`).join(''),
    strokes: strokes(),
    week_wide: drawWeek(week, visit.id, 'wide'),
    week_narrow: drawWeek(week, visit.id, 'narrow'),
    week_names: layoutWeek(week, FIELDS.wide).tracks.filter((t) => t.label).map((t) => esc(t.session.source)).join(', '),
    link: LINK,
  };
  const page = readFileSync(file('page.html'), 'utf8')
    .replace(/{{rail (\w+) (\d)(?: (\d+))?( end)?}}/g, (_, kind, lane, n, last) => rail(kind, Number(lane), n, last))
    .replace(/{{at (\d+)}}/g, (_, n) => `${seconds(steps[n - 1].at_ms)} s`)
    .replace(/{{lane (\w+)}}/g, (_, k) => `${count(week.visits.filter((v) => v.surfaces.includes(k)).length)} visits, ${count(week.events[k].reduce((a, b) => a + b, 0))} events`)
    .replace(/{{(low|medium|high|critical)}}/g, (_, s) => severity(s))
    .replace(/{{(\w+)}}/g, (all, key) => values[key] ?? all);
  const left = page.match(/{{[^}]*}}/);
  if (left) throw new Error(`page.html: nothing to put in ${left[0]}`);
  return page;
}

// ---- Taking the visits again ---------------------------------------------------------

async function refresh(base) {
  const url = new URL(base);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1') throw new Error('--refresh takes the http://127.0.0.1:<port> address the demo printed');
  const token = process.env.AEGISMESH_TOKEN;
  if (!token) throw new Error('set AEGISMESH_TOKEN to the token the demo printed');
  const get = async (path) => {
    const res = await fetch(new URL(`/api/v1${path}`, url), { headers: { authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    return res.json();
  };
  const { sessions, next_cursor: more } = await get('/sessions?window=7d&limit=200');
  if (more) throw new Error('more than 200 sessions: is this --seed small?');
  // The demo's one live visit comes from loopback and marks its start.
  const live = sessions.find((s) => s.source === '127.0.0.1');
  if (!live || Date.now() - Date.parse(live.first_seen) > 5 * 60e3) throw new Error('start a fresh demo: this one is not a demo or is over five minutes old');
  const listed = sessions.find((s) => s.source === SOURCE && s.max_severity === 'critical');
  if (!listed?.campaign_id) throw new Error(`no critical visit from ${SOURCE} in a campaign: choose another visit and rewrite page.html around it`);
  const v = await get(`/sessions/${listed.id}`);
  const camp = await get(`/campaigns/${listed.campaign_id}`);
  const t0 = Date.parse(v.first_seen);
  // "Now" is rounded to ten minutes: it depends on how long the demo took to
  // start. Times in the week are seconds from this visit's first step.
  const now = Math.round((Date.parse(live.first_seen) - t0) / 600e3) * 600;
  // Events per lane in 56 steps of three hours, as the console's Field has
  // them, counted here so that the steps end at that same "now".
  const events = Object.fromEntries(SURFACES.map((k) => [k, Array(56).fill(0)]));
  for (let cursor = ''; ;) {
    const page = await get(`/events?limit=200${cursor && `&cursor=${encodeURIComponent(cursor)}`}`);
    for (const e of page.events) {
      const step = Math.floor(((Date.parse(e.time) - t0) / 1000 - now + 7 * DAY) / (3 * 3600));
      if (e.source !== live.source && events[e.sensor.kind]) events[e.sensor.kind][Math.max(0, Math.min(55, step))]++;
    }
    cursor = page.next_cursor;
    if (!cursor) break;
  }
  const last = (s) => s.step_marks.at(-1).index;
  const data = {
    about: 'Synthetic visits of `aegismesh demo --console --seed small`, taken by build.mjs --refresh. Do not edit by hand.',
    visit: {
      id: v.id, source: v.source, severity: v.max_severity, reading: v.actor.assessment, basis: v.actor.basis,
      signals: v.actor.signals.map(({ code, strength, present }) => ({ code, strength, present })),
      events: v.timeline.map((e) => ({ at_ms: Date.parse(e.time) - t0, sensor: e.sensor, class: e.classification, summary: e.summary, rules: e.rule_ids })),
    },
    // This visit first, then those that went furthest.
    route: camp.sessions
      .sort((a, b) => (b.id === v.id) - (a.id === v.id) || b.step_marks.length - a.step_marks.length || last(b) - last(a))
      .map((s) => ({ id: s.id, source: s.source, severity: s.max_severity, reading: s.actor.assessment, rules: s.rule_ids, marks: s.step_marks.map((m) => [m.index, m.offset_ms]) })),
    week: {
      now_s: now,
      events,
      visits: sessions.filter((s) => s !== live)
        .map((s) => ({
          id: s.id, source: s.source, start_s: Math.round((Date.parse(s.first_seen) - t0) / 1000), lasts_s: Math.round(s.duration_ms / 1000),
          severity: s.max_severity, reading: s.actor.assessment, surfaces: SURFACES.filter((k) => s.sensor_kinds.includes(k)), events: s.event_count,
          canary: s.classification_counts.canary_invocation || 0, links: s.classification_counts.correlation_signal || 0, campaign: Boolean(s.campaign_id), rules: s.rule_ids,
        }))
        .sort((a, b) => a.start_s - b.start_s || (a.id < b.id ? -1 : 1)),
    },
  };
  // One line per event or visit, so a diff shows what moved.
  const text = JSON.stringify(data, null, 1)
    .replace(/\[[\d,\s]+\]/g, (a) => a.replace(/\s/g, ''))
    .replace(/\{[^{}]*"[^{}]*\}/g, (o) => { const flat = JSON.parse(o); return flat.http ? o : JSON.stringify(flat); });
  writeFileSync(DATA, `${text}\n`);
  console.log(`visits.json: ${data.visit.events.length} events, ${data.route.length} visits on the route, ${data.week.visits.length} in the week`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [flag, base, ...rest] = process.argv.slice(2);
  try {
    if ((flag && flag !== '--refresh') || rest.length || (flag && !base)) throw new Error('usage: build.mjs [--refresh http://127.0.0.1:PORT]');
    if (flag) await refresh(base);
    const html = render();
    writeFileSync(PAGE, html);
    console.log(`site/index.html: ${Buffer.byteLength(html)} bytes`);
  } catch (err) {
    console.error(`landing page not written: ${err.message}`);
    process.exitCode = 1;
  }
}
