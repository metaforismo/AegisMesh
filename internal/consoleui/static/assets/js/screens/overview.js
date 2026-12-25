// The Field: every recent visit across the decoys, on one time axis, under
// a title that is the answer ("7,041 events in the last 24 hours, about three
// times the day before"). Then what to open first, what is new, and what a
// worried reader asks next: whether anything real was reached.
//
// The overview request decides whether the screen can draw at all. Visits,
// the groups, the digest, campaigns and the posture are optional: an older
// server leaves them out and the screen says less, never something false.
// Every count comes from the server; the visits read here are only drawn.

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow, DIGEST_WINDOWS } from '../lib/route.js';
import { severityLabel } from '../lib/taxonomy.js';
import { formatCount, formatRelative, formatMoment } from '../lib/format.js';
import { pageHead, aboutData, segmented, sevChip, evidence, sourceName, eventSummary, barList, link, clsChip, empty } from '../ui/components.js';
import { fieldView, trackGlyph, carryGlyph } from '../ui/track.js';
import { downloadMenu } from '../ui/download-menu.js';
import { rankByNode, describeOrigin } from '../lib/origin.js';
import { comparable, fieldAnswer, fieldLead, whatChanged, readGroups, groupFacts, whereToBegin, visitBrief, readingOf } from '../lib/visit.js';
import { readCoverage, readVisitors, coverageNote, isPartial, sinceText } from '../lib/coverage.js';
import { readMemory, visitSeen, unknownNote, memoryNotes } from '../lib/memory.js';
import { addressScope } from '../lib/address.js';
import { seenNote } from '../ui/memory.js';
import { caseMark, casesOf } from '../ui/case-mark.js';
import { postureCounts, plural } from '../lib/insight.js';
import { eventHref } from './shared.js';

const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WINDOW_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
const WHEN = { '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days' };
const PAGE = 200;
// Older visits read in the background, so a busy field is not only the last
// few minutes. They fill free rows; nothing already drawn moves.
const MORE_PAGES = 2;
const LISTED = 6;
const GROUPS = 6;
const PATIENCE = 400;

export const routeHref = (r) => (r ? (r.params ? href(r.name, ...r.params, r.query || {}) : href(r.name, r.query || {})) : null);

// Settled value, or undefined when it is not there within `ms`: the screen
// shows what it has and the rest arrives in place.
const within = (promise, ms) => Promise.race([promise, new Promise((resolve) => setTimeout(resolve, ms))]);

const segmentNodes = (segments) => segments.map((s) => (s.t === 'num' ? h('strong', null, s.v) : s.t === 'ev' ? evidence(s.v, { max: 40 }) : s.v));

function leadLine(ov, since, window, quals) {
  const clauses = fieldLead(ov, { since, window });
  return [
    clauses.map((c, i) => [i ? (i === clauses.length - 1 ? ' and ' : ', ') : null, h('a', { class: 'lead-link', href: routeHref(c.route) }, segmentNodes(c.segments))]),
    clauses.length ? '.' : null,
    quals.length ? h('span', { class: 'page-head__qual' }, ` ${quals.join(' ')}`) : null];
}

// ---- Worth a look --------------------------------------------------------------------

// One visitor inside a group: the group already says why. `known` has the
// visits read for the drawing, which say whether the visitor came before.
function visitRow(s, known, mem, res = null) {
  return h('li', null, h('a', { class: 'look', href: href('sessions', s.id) },
    trackGlyph(s),
    h('span', { class: 'look__who' }, sourceName(s.source, { max: 32 }), h('span', null, `${readingOf(s).short}, ${visitBrief(s)}`), seenNote(visitSeen(s.visitor || known.get(s.id), mem)), caseMark(casesOf(res, s.source), { linked: false })),
    h('span', { class: 'look__side' }, sevChip(s.max_severity), h('span', { class: 'look__when' }, formatRelative(s.last_seen)))));
}

// Visits from the machine AegisMesh runs on: a test and an intruder's own
// process look the same here, so they are told apart from everybody else's
// and never left out. `drawn` are the visits read for the drawing.
const isHere = (s) => (typeof s?.locality === 'string' ? s.locality === 'this_machine' : addressScope(s?.source) === 'loopback');
function hereSection(groups, drawn, known, mem) {
  const by = new Map([...drawn, ...groups.groups.flatMap((g) => g.examples)].filter(isHere).map((s) => [s.id, s]));
  const visits = [...by.values()].sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen));
  const n = groups.local.machine;
  if (!n && !visits.length) return null;
  return h('section', { class: ['look-group', 'look-group--here'] },
    h('h3', null, 'From this machine itself'),
    h('p', { class: 'look-group__first' }, 'It can be a test or a health check, or something running here that should not be.'),
    visits.length ? h('ul', { class: 'looks' }, visits.slice(0, 3).map((s) => visitRow(s, known, mem, groups))) : null,
    visits.length > 3 ? h('p', { class: 'note' }, `The newest 3 of ${formatCount(visits.length)} visits.`) : null);
}

// The first group is the most telling one. When it asks for something to be
// done, that is said there, with the file it takes.
function beginNote(ctx, g, window) {
  const text = whereToBegin(g.code);
  // Null for a role that may not export: then the sentence is all there is.
  const files = text ? downloadMenu(ctx, { label: 'Get their addresses', scope: { window }, filters: { group: g.code }, covers: `the visitors who ${g.clause}`, coversAll: `everyone who came in ${WHEN[window]}, not only this group` }) : null;
  return text ? h('div', { class: 'begin' }, h('p', null, h('strong', null, 'Begin here. '), text),
    files ? h('div', { class: 'btn-row' }, files) : null) : null;
}

// `groups` is the server's own grouping: null when it has none, undefined
// while it is on its way. Each heading opens the whole group.
function lookSection(ctx, groups, ov, known = new Map(), drawn = []) {
  const mem = groups?.memory || null;
  const signals = Array.isArray(ov.recent_signals) ? ov.recent_signals : [];
  const shown = (groups?.groups || []).filter((g) => g.adds).slice(0, GROUPS);
  let body;
  if (shown.length) {
    body = [
      shown.map((g, i) => h('section', { class: 'look-group' },
        h('h3', null, h('a', { class: 'look-group__all', href: href('sessions', { window: ov.window, group: g.code }), 'aria-label': `${g.text}: see all` }, g.text, h('span', { class: 'look-group__see', 'aria-hidden': 'true' }, 'See all'))),
        groupFacts(g, groups) ? h('p', { class: 'look-group__first' }, groupFacts(g, groups)) : null,
        i ? null : beginNote(ctx, g, ov.window),
        g.examples.some((s) => !isHere(s)) ? h('ul', { class: 'looks' }, g.examples.filter((s) => !isHere(s)).slice(0, i ? 2 : 3).map((s) => visitRow(s, known, mem, groups))) : null)),
      hereSection(groups, drawn, known, mem),
      h('p', { class: 'quiet' }, [shown.length > 1 ? 'Someone who did two of these counts in both.' : '', groups.period?.note || '', coverageNote(groups.coverage, 'The visits that can be opened'), unknownNote(groups.seen, mem)].filter(Boolean).join(' '))];
  } else if (groups === undefined) body = h('div', { class: 'looks looks--wait', 'aria-hidden': 'true' }, Array.from({ length: 4 }, () => h('span', { class: 'skeleton' })));
  else if (!groups && signals.length) {
    // No grouping on this server: the newest links made by rules are the
    // next best place to start.
    body = h('ul', { class: 'looks' }, signals.slice(0, LISTED).map((s) => h('li', null, h('a', { class: ['look', 'look--event'], href: eventHref(s) },
      h('span', { class: 'look__body' }, h('span', null, eventSummary(s, { max: 90 })), clsChip(s.classification)),
      h('span', { class: 'look__side' }, sevChip(s.severity, { none: 'Signal' }), h('span', { class: 'look__when' }, formatRelative(s.time)))))));
  } else body = h('p', { class: 'quiet' }, 'Nothing stands out in this window.');
  return h('section', { class: 'area', 'aria-labelledby': 'look-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'look-title', tabindex: '-1' }, 'Worth a look'), link(href('sessions', { window: ov.window }), 'All visits')),
    body);
}

// ---- What changed ----------------------------------------------------------------------

const BEFORE = { '1h': 'the hour before', '24h': 'the day before', '7d': 'the week before' };

function changeSection(rows, open, window, whole, note) {
  const row = (n, text, to, extra) => h('li', null, h('a', { class: 'change-row', href: to },
    h('span', { class: 'change-row__n' }, formatCount(n)), h('span', { class: 'change-row__t' }, text, extra ? h('span', { class: 'change-row__note' }, `, ${extra}`) : null)));
  return h('section', { class: 'area', 'aria-labelledby': 'change-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'change-title' }, whole ? `New since ${BEFORE[window]}` : 'What the decoys caught'), DIGEST_WINDOWS.includes(window) ? link(href('digest', { window }), 'Read the digest') : null),
    rows.length ? h('ul', { class: 'changes' }, rows.map((r) => row(r.n, r.text, routeHref(r.route), r.note))) : h('p', { class: 'quiet' }, 'Nothing new to report.'),
    rows.length && note ? h('p', { class: 'note' }, note) : null,
    open.length ? [h('h3', { class: 'area__sub' }, 'Still open'), h('ul', { class: 'changes' }, open.map((r) => row(r.n, r.text, r.to)))] : null);
}

// The question a manager asks, answered with what the console can know. Said
// here once, in full; the guide has the longer version.
function realSection(ctx, window) {
  return h('section', { class: ['area', 'real'], 'aria-labelledby': 'real-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'real-title' }, 'Was anything real reached?'), h('a', { href: '#/guide?t=realsystems' }, 'How to find out')),
    h('p', null, h('strong', null, 'AegisMesh cannot tell you.'), ' Everything counted here happened on a decoy, where nothing is real. It does not watch your own systems, so the same visitors may have tried those too.'),
    h('p', null, 'To find out, look for these addresses in your firewall, proxy and sign-in logs.'),
    h('div', { class: 'btn-row' }, downloadMenu(ctx, { label: 'Get the addresses', scope: { window }, covers: `everyone who came in ${WHEN[window]}` })));
}

// ---- When there is nothing to draw ---------------------------------------------------------

function firstRun() {
  const step = (title, cmd) => h('li', null, h('p', null, title), h('code', { class: 'cmd' }, cmd));
  return h('section', { class: 'firstrun', 'aria-label': 'First steps' },
    h('p', null, 'Decoys have no legitimate users, so a quiet console is normal. If you expected traffic:'),
    h('ol', null,
      step('Check the runtime', 'aegismesh doctor --config mesh.yaml'),
      step('Check that every decoy can listen', 'aegismesh run --config mesh.yaml --dry-run'),
      step('Try it with synthetic evidence', 'aegismesh demo --console')));
}

export default {
  title: 'Field',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const opts = { signal: ctx.signal };
    const optional = (name, ...args) => (ctx.api[name] ? ctx.api[name](...args, opts).catch(() => null) : Promise.resolve(null));
    const sessionsP = optional('sessions', { window }, '', PAGE);
    const groupsP = optional('visitGroups', window).then(readGroups);
    const digestP = DIGEST_WINDOWS.includes(window) ? optional('digest', window) : Promise.resolve(null);
    const campaignsP = optional('campaigns');
    const postureP = optional('posture');
    const [ov, node] = await Promise.all([ctx.api.overview(window, opts), optional('node')]);
    const early = await within(Promise.all([sessionsP, groupsP, digestP, campaignsP, postureP]), PATIENCE);

    const end = Number.isFinite(Date.parse(ov.generated_at)) ? Date.parse(ov.generated_at) : Date.now();
    const start = end - WINDOW_MS[window];
    const since = new Date(start).toISOString().replace('.000Z', 'Z');
    const buckets = Array.isArray(ov.buckets) ? ov.buckets : [];
    const bySensor = Array.isArray(ov.by_sensor) ? ov.by_sensor : [];
    const answer = fieldAnswer(ov, window);
    const forwarded = Array.isArray(ov.by_node);
    const history = node?.index?.history;
    const cover = readCoverage(ov.window_coverage);
    const signals = Number.isInteger(ov.tool_signals) ? ov.tool_signals : 0;
    const who = readVisitors(ov.visitors);

    // Limits that change how the title reads stay beside it, in a few words;
    // the panel has the rest.
    const quals = [
      answer.kind === 'busy' && ov.generated_at ? `As of ${formatMoment(ov.generated_at)}.` : '',
      isPartial(cover) ? coverageNote(cover) : '',
      who?.period?.note || '',
      !cover && history === 'truncated' ? 'Counts cover the newest events only.' : '',
      history === 'unavailable' && !(forwarded && node?.storage?.encrypted !== true) ? 'Since process start only.' : '',
      forwarded && answer.kind === 'busy' ? 'Includes forwarded copies.' : '',
    ].filter(Boolean);
    const about = [
      ['Events are observations, not incidents', ['Each one is something a decoy recorded. ', h('a', { href: '#/guide?t=classification' }, 'What the three kinds of event mean')]],
      signals ? ['What the title counts', `What visitors did, which is what the lanes add up to. AegisMesh also wrote ${plural(signals, 'signal')} of its own, linking those events. They are not counted in the title; the strip at the bottom shows them in plum.`] : null,
      ['Where the counts come from', [isPartial(cover) ? `${coverageNote(cover, 'The counts')} ` : 'The console’s copy in memory, which holds the newest events. Older evidence stays on disk. ', h('code', null, 'aegismesh inspect'), ' reads it.']],
      ['Where the visits come from', 'A visit is what one source did until it went quiet for 30 minutes. Visits are rebuilt from the newest events. A source is an address as recorded: several people can share one, and one person can use several.'],
      who && isPartial(cover) ? ['Why two dates', `The console remembers every visitor ${sinceText(who.period?.from)}, but holds only the newest events. So visitors are counted over the whole window, and events only as far back as they can be read. ${plural(who.gone, 'visitor')} can no longer be opened event by event.`] : null,
      who?.local.note ? ['Addresses that are not from outside', who.local.note] : null,
      ...memoryNotes(readMemory(ov.visitor_memory)),
      ['Which visits are drawn', 'All that fit, the most telling first: highest severity, then planted credentials and decoy tools. A visit that would cover another is left out and counted. The pale band behind each lane counts every event, drawn or not.'],
      history === 'unavailable' && node?.storage?.encrypted === true ? ['Evidence is encrypted at rest', 'The runtime holds no key to read it back, so stored history from before this start cannot be shown.'] : null,
      forwarded ? ['Forwarded evidence', 'This hub also counts events its enrolled nodes forwarded. Forwarding is experimental and best effort: losses are counted per node on the Fleet page, history starts at the hub’s last restart, and each node’s own store remains the authoritative record.'] : null,
    ];

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => ctx.navigate(href('overview', { window: w })) }));
    // On phones the panel's button joins the drawing's own controls, so the
    // drawing starts a row higher.
    const narrow = Boolean(globalThis.matchMedia?.('(max-width: 45rem)').matches);
    const head = pageHead({ title: answer.title, lead: answer.kind === 'busy' ? leadLine(ov, since, window, quals) : quals.length ? quals.join(' ') : null, about: narrow && answer.kind !== 'empty' ? null : about });

    const tour = () => { import('../ui/tour.js').then((m) => { if (!m.tourDone()) m.startTour(); }).catch(() => {}); };

    if (answer.kind === 'empty') {
      const quiet = ov?.index?.events !== 0;
      mount(root, head, quiet
        ? h('div', { class: 'area' }, empty('The decoys were left alone', Number(ov?.index?.events) > 0 ? `The console holds ${plural(ov.index.events, 'earlier event')}.` : '', h('div', { class: 'btn-row' },
          window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('overview', { window: '7d' }) }, 'Show 7 days') : null, h('a', { class: 'btn', href: href('events') }, 'All events')), { art: true }))
        : firstRun());
      return { mounted: tour };
    }

    const [firstSessions, firstGroups, firstDigest, firstCampaigns, firstPosture] = early || [];
    const scanOf = (r) => (r?.bounds?.scan_truncated === true ? { scanLimited: true, scanned: Number(r.bounds.scanned_events) || 0 } : { scanLimited: false });
    const listOf = (r) => (Array.isArray(r?.sessions) ? r.sessions : []);
    const sessions = listOf(firstSessions);
    const field = fieldView({
      sessions, total: firstSessions?.total_matched, limit: PAGE * (1 + MORE_PAGES), lanes: bySensor, buckets, start, end,
      loading: !early, ...scanOf(firstSessions),
      onRange: (range) => ctx.navigate(href('events', range)),
      tools: narrow ? aboutData(about.filter(Boolean), { label: 'About' }) : null,
    });
    // The drawing holds many stops for a keyboard: one press goes past it.
    const past = h('a', { class: 'skip-inline', href: '#/skip' }, 'Skip to “Worth a look”');
    past.addEventListener('click', (e) => { e.preventDefault(); const t = root.querySelector('#look-title'); t?.focus(); t?.scrollIntoView?.({ block: 'start' }); });

    const lookSlot = h('div');
    const changeSlot = h('div');
    // Whether a visitor came before is said by the visits read for the drawing.
    const known = new Map();
    const drawn = [];
    const learn = (list) => { drawn.push(...list); for (const s of list) if (s?.visitor) known.set(s.id, s.visitor); };
    learn(sessions);
    let groupsNow;
    let lacking = false;
    const paintLook = (groups) => {
      groupsNow = groups;
      lacking = Boolean(groups?.memory) && groups.groups.some((g) => g.examples.some((s) => !known.has(s.id)));
      mount(lookSlot, lookSection(ctx, groups, ov, known, drawn));
    };
    const paintChange = (digest, campaigns, posture) => {
      const pc = posture && Array.isArray(posture.checks) ? postureCounts(posture) : null;
      const open = [
        Number(ov.open_investigations) > 0 ? { n: ov.open_investigations, text: ov.open_investigations === 1 ? 'open case' : 'open cases', to: href('investigations', { status: 'open' }) } : null,
        pc?.attention ? { n: pc.attention, text: `configuration ${pc.attention === 1 ? 'check needs' : 'checks need'} attention`, to: href('posture', { show: 'attention' }) } : null,
      ].filter(Boolean);
      mount(changeSlot, changeSection(whatChanged({ ov, digest, campaigns, window, since }), open, window, comparable(ov, window), coverageNote(readCoverage(digest?.window_coverage), 'These two')));
    };
    paintLook(early ? firstGroups : undefined);
    paintChange(firstDigest, firstCampaigns, firstPosture);

    const rules = (Array.isArray(ov.top_rules) ? ov.top_rules : []).slice(0, 5);
    const sources = (Array.isArray(ov.top_sources) ? ov.top_sources : []).slice(0, 5);
    const nodes = forwarded ? rankByNode(ov.by_node).slice(0, 6) : [];
    const column = (title, to, body) => h('section', { class: 'band__col' }, h('div', { class: 'area__head' }, h('h2', null, title), to), body);
    mount(root, head, past, field.el,
      h('div', { class: 'split' }, lookSlot, h('div', { class: 'split__side' }, changeSlot, realSection(ctx, window))),
      h('div', { class: 'band' },
        sources.length ? column('Busiest visitors', link(href('sources', { window, sort: 'events' }), 'All sources'), h('p', { class: 'note' }, isPartial(cover) ? `Events and signals ${sinceText(cover.oldest)}` : 'Events and signals'), barList(sources.map((s) => ({
          label: sourceName(s.source, { max: 32 }), value: s.events, valueText: formatCount(s.events), href: href('sources', s.source),
        })))) : null,
        rules.length ? column('Rules that fired most', link(href('rules'), 'All rules'), barList(rules.map((r) => ({
          label: h('span', { class: 'rule-label' }, h('span', { class: 'rule-label__title', title: typeof r.title === 'string' ? r.title : null }, r.title || r.rule_id), h('code', null, r.rule_id), r.severity ? h('span', { class: 'visually-hidden' }, `, ${severityLabel(r.severity)} severity`) : null),
          value: r.events, valueText: formatCount(r.events), href: href('events', { rule: r.rule_id, since }),
        })))) : null,
        nodes.length ? column('Where it was seen', link(href('fleet'), 'Fleet'), barList(nodes.map((r) => {
          const o = describeOrigin(r);
          return { label: o.local ? 'This node' : h('code', null, o.name), value: r.events, valueText: formatCount(r.events), href: href('events', { node: r.id, since }) };
        }))) : null));
    carryGlyph(root);

    // What was not ready arrives in place.
    if (!early) {
      sessionsP.then((r) => { learn(listOf(r)); if (!ctx.signal.aborted) field.add(listOf(r), { total: Number(r?.total_matched) || 0, ...scanOf(r) }); });
      groupsP.then((g) => { if (!ctx.signal.aborted) paintLook(g); });
      Promise.all([digestP, campaignsP, postureP]).then((r) => { if (!ctx.signal.aborted) paintChange(...r); });
    }
    // More visits for the drawing. No number on the page depends on them.
    sessionsP.then(async (r) => {
      let cursor = r?.next_cursor || '';
      for (let i = 0; cursor && i < MORE_PAGES && !ctx.signal.aborted; i++) {
        let next = null;
        try {
          next = await ctx.api.sessions({ window }, cursor, PAGE, opts);
        } catch {
          // The evidence changed under the cursor: what is drawn stands, and
          // the note already says how many of how many.
          return;
        }
        if (ctx.signal.aborted) return;
        field.add(listOf(next));
        learn(listOf(next));
        cursor = next?.next_cursor || '';
      }
      if (lacking && known.size && !lookSlot.contains(document.activeElement)) paintLook(groupsNow);
    });
    return { mounted: tour };
  },
};
