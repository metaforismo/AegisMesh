// The Field: every recent visit across the decoys, on one time axis, under
// a title that is the answer ("785 events in the last 24 hours, about three
// times the day before"). Then what to open first and what is new.
//
// The overview request decides whether the screen can draw at all. Visits,
// the digest, campaigns and the posture are optional: an older server
// leaves them out and the screen says less, never something false.

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow, DIGEST_WINDOWS } from '../lib/route.js';
import { severityLabel } from '../lib/taxonomy.js';
import { formatCount, formatRelative } from '../lib/format.js';
import { pageHead, aboutData, segmented, sevChip, evidence, eventSummary, barList, link, clsChip, empty } from '../ui/components.js';
import { fieldView, trackGlyph, carryGlyph } from '../ui/track.js';
import { rankByNode, describeOrigin } from '../lib/origin.js';
import { comparable, fieldAnswer, fieldLead, whatChanged, lookGroups, visitBrief, readingOf } from '../lib/visit.js';
import { postureCounts, plural } from '../lib/insight.js';
import { eventHref } from './shared.js';

const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WINDOW_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
const PAGE = 200;
// Older visits read in the background, so a busy field is not only the last
// few minutes. They fill free rows; nothing already drawn moves.
const MORE_PAGES = 2;
const LISTED = 6;
const PATIENCE = 400;

export const routeHref = (r) => (r ? (r.params ? href(r.name, ...r.params, r.query || {}) : href(r.name, r.query || {})) : null);

// Settled value, or undefined when it is not there within `ms`: the screen
// shows what it has and the rest arrives in place.
const within = (promise, ms) => Promise.race([promise, new Promise((resolve) => setTimeout(resolve, ms))]);

const segmentNodes = (segments) => segments.map((s) => (s.t === 'num' ? h('strong', null, s.v) : s.t === 'ev' ? evidence(s.v, { max: 40 }) : s.v));

function leadLine(ov, since, quals) {
  const clauses = fieldLead(ov, { since });
  return [
    clauses.map((c, i) => [i ? (i === clauses.length - 1 ? '. ' : ', ') : null, h('a', { class: 'lead-link', href: routeHref(c.route) }, segmentNodes(capFirst(c.segments, i > 0 && i === clauses.length - 1)))]),
    clauses.length ? '.' : null,
    quals.length ? h('span', { class: 'page-head__qual' }, ` ${quals.join(' ')}`) : null];
}
// The last clause starts its own sentence.
const capFirst = (segments, on) => (on && segments[0]?.t === 'text' ? [{ ...segments[0], v: segments[0].v[0].toUpperCase() + segments[0].v.slice(1) }, ...segments.slice(1)] : segments);

// ---- Worth a look --------------------------------------------------------------------

// One visitor inside a group: the group already says why.
function visitRow(s) {
  return h('li', null, h('a', { class: 'look', href: href('sessions', s.id) },
    trackGlyph(s),
    h('span', { class: 'look__who' }, evidence(s.source, { max: 32 }), h('span', null, `${readingOf(s).short}, ${visitBrief(s)}`)),
    h('span', { class: 'look__side' }, sevChip(s.max_severity), h('span', { class: 'look__when' }, formatRelative(s.last_seen)))));
}

function lookSection(sessions, state, ov, total) {
  const titles = Object.fromEntries((Array.isArray(ov.top_rules) ? ov.top_rules : []).filter((r) => typeof r?.rule_id === 'string').map((r) => [r.rule_id, r]));
  const groups = lookGroups(sessions, { titles });
  const signals = Array.isArray(ov.recent_signals) ? ov.recent_signals : [];
  let body;
  if (groups.length) {
    body = [
      groups.map((g) => h('section', { class: 'look-group' }, h('h3', null, g.text), h('ul', { class: 'looks' }, g.visits.map(visitRow)))),
      total > sessions.length ? h('p', { class: 'quiet' }, `From the newest ${formatCount(sessions.length)} of ${formatCount(total)} visits.`) : null];
  }
  else if (state === 'loading') body = h('div', { class: 'looks looks--wait', 'aria-hidden': 'true' }, Array.from({ length: 4 }, () => h('span', { class: 'skeleton' })));
  else if (signals.length) {
    // No session list on this server: the newest correlation signals are the
    // next best place to start.
    body = h('ul', { class: 'looks' }, signals.slice(0, LISTED).map((s) => h('li', null, h('a', { class: ['look', 'look--event'], href: eventHref(s) },
      h('span', { class: 'look__body' }, h('span', null, eventSummary(s, { max: 90 })), clsChip(s.classification)),
      h('span', { class: 'look__side' }, sevChip(s.severity, { none: 'Signal' }), h('span', { class: 'look__when' }, formatRelative(s.time)))))));
  } else body = h('p', { class: 'quiet' }, 'Nothing stands out in this window.');
  return h('section', { class: 'area', 'aria-labelledby': 'look-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'look-title' }, 'Worth a look'), link(href('sessions', { window: ov.window }), 'All sessions')),
    body);
}

// ---- What changed ----------------------------------------------------------------------

const BEFORE = { '1h': 'the hour before', '24h': 'yesterday', '7d': 'the week before' };

function changeSection(rows, open, window, whole) {
  const row = (n, text, to, note) => h('li', null, h('a', { class: 'change-row', href: to },
    h('span', { class: 'change-row__n' }, formatCount(n)), h('span', { class: 'change-row__t' }, text, note ? h('span', { class: 'change-row__note' }, `, ${note}`) : null)));
  return h('section', { class: 'area', 'aria-labelledby': 'change-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'change-title' }, whole ? `New since ${BEFORE[window]}` : 'What the decoys caught'), DIGEST_WINDOWS.includes(window) ? link(href('digest', { window }), 'Read the digest') : null),
    rows.length ? h('ul', { class: 'changes' }, rows.map((r) => row(r.n, r.text, routeHref(r.route), r.note))) : h('p', { class: 'quiet' }, 'Nothing new to report.'),
    open.length ? [h('h3', { class: 'area__sub' }, 'Still open'), h('ul', { class: 'changes' }, open.map((r) => row(r.n, r.text, r.to)))] : null);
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
    const sessionsP = optional('sessions', window, '', '', PAGE);
    const digestP = DIGEST_WINDOWS.includes(window) ? optional('digest', window) : Promise.resolve(null);
    const campaignsP = optional('campaigns');
    const postureP = optional('posture');
    const [ov, node] = await Promise.all([ctx.api.overview(window, opts), optional('node')]);
    const early = await within(Promise.all([sessionsP, digestP, campaignsP, postureP]), PATIENCE);

    const end = Number.isFinite(Date.parse(ov.generated_at)) ? Date.parse(ov.generated_at) : Date.now();
    const start = end - WINDOW_MS[window];
    const since = new Date(start).toISOString().replace('.000Z', 'Z');
    const buckets = Array.isArray(ov.buckets) ? ov.buckets : [];
    const bySensor = Array.isArray(ov.by_sensor) ? ov.by_sensor : [];
    const answer = fieldAnswer(ov, window);
    const forwarded = Array.isArray(ov.by_node);
    const history = node?.index?.history;

    // Limits that change how the title reads stay beside it, in a few words;
    // the panel has the rest.
    const quals = [
      history === 'truncated' ? 'Counts cover the newest events only.' : '',
      history === 'unavailable' && !(forwarded && node?.storage?.encrypted !== true) ? 'Since process start only.' : '',
      forwarded && answer.kind === 'busy' ? 'Includes forwarded copies.' : '',
    ].filter(Boolean);
    const about = [
      ['Events are observations, not incidents', ['Each one is something a decoy recorded. ', h('a', { href: '#/guide?t=classification' }, 'What the three kinds of event mean')]],
      ['Where the counts come from', ['The console’s bounded in-memory index, not every event ever stored. Older evidence stays on disk: ', h('code', null, 'aegismesh inspect'), ' reads it.']],
      ['Where the visits come from', 'Visits are rebuilt from the newest indexed events: consecutive events from one source, split after 30 quiet minutes. A source is an address as recorded; several people can share one, and one person can use several.'],
      ['Which visits are drawn', 'All that fit, the most telling first: highest severity, then planted credentials and canaries. A visit that would cover another is left out and counted. The pale band behind each lane counts every event, drawn or not.'],
      history === 'unavailable' && node?.storage?.encrypted === true ? ['Evidence is encrypted at rest', 'The runtime holds no key to read it back, so stored history from before this start cannot be shown.'] : null,
      forwarded ? ['Forwarded evidence', 'This hub also counts events its enrolled nodes forwarded. Forwarding is experimental and best effort: losses are counted per node on the Fleet page, history starts at the hub’s last restart, and each node’s own store remains the authoritative record.'] : null,
    ];

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => ctx.navigate(href('overview', { window: w })) }));
    // On phones the panel's button joins the drawing's own controls, so the
    // drawing starts a row higher.
    const narrow = Boolean(globalThis.matchMedia?.('(max-width: 45rem)').matches);
    const head = pageHead({ title: answer.title, lead: answer.kind === 'busy' ? leadLine(ov, since, quals) : quals.length ? quals.join(' ') : null, about: narrow && answer.kind !== 'empty' ? null : about });

    let mounted = false;
    const tour = () => { mounted = true; import('../ui/tour.js').then((m) => { if (!m.tourDone()) m.startTour(); }).catch(() => {}); };

    if (answer.kind === 'empty') {
      const quiet = ov?.index?.events !== 0;
      mount(root, head, quiet
        ? h('div', { class: 'area' }, empty('The decoys were left alone', Number(ov?.index?.events) > 0 ? `The index holds ${plural(ov.index.events, 'earlier event')}.` : '', h('div', { class: 'btn-row' },
          window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('overview', { window: '7d' }) }, 'Show 7 days') : null, h('a', { class: 'btn', href: href('events') }, 'All events')), { art: true }))
        : firstRun());
      return { mounted: tour };
    }

    const [firstSessions, firstDigest, firstCampaigns, firstPosture] = early || [];
    const scanOf = (r) => (r?.bounds?.scan_truncated === true ? { scanLimited: true, scanned: Number(r.bounds.scanned_events) || 0 } : { scanLimited: false });
    const listOf = (r) => (Array.isArray(r?.sessions) ? r.sessions : []);
    const sessions = listOf(firstSessions);
    const field = fieldView({
      sessions, total: firstSessions?.total_matched, limit: PAGE * (1 + MORE_PAGES), lanes: bySensor, buckets, start, end,
      loading: !early, ...scanOf(firstSessions),
      onRange: (range) => ctx.navigate(href('events', range)),
      tools: narrow ? aboutData(about.filter(Boolean), { label: 'About' }) : null,
    });

    let grandTotal = Number(firstSessions?.total_matched) || sessions.length;
    const lookSlot = h('div');
    const changeSlot = h('div');
    const paintLook = (list, state) => mount(lookSlot, lookSection(list, state, ov, grandTotal));
    const paintChange = (digest, campaigns, posture) => {
      const pc = posture && Array.isArray(posture.checks) ? postureCounts(posture) : null;
      const open = [
        Number(ov.open_investigations) > 0 ? { n: ov.open_investigations, text: ov.open_investigations === 1 ? 'open investigation' : 'open investigations', to: href('investigations', { status: 'open' }) } : null,
        pc?.attention ? { n: pc.attention, text: `configuration ${pc.attention === 1 ? 'check needs' : 'checks need'} attention`, to: href('posture', { show: 'attention' }) } : null,
      ].filter(Boolean);
      mount(changeSlot, changeSection(whatChanged({ ov, digest, campaigns, window, since }), open, window, comparable(ov, window)));
    };
    paintLook(sessions, early ? 'ready' : 'loading');
    paintChange(firstDigest, firstCampaigns, firstPosture);

    const rules = (Array.isArray(ov.top_rules) ? ov.top_rules : []).slice(0, 5);
    const sources = (Array.isArray(ov.top_sources) ? ov.top_sources : []).slice(0, 5);
    const nodes = forwarded ? rankByNode(ov.by_node).slice(0, 6) : [];
    const column = (title, to, body) => h('section', { class: 'band__col' }, h('div', { class: 'area__head' }, h('h2', null, title), to), body);
    mount(root, head, field.el,
      h('div', { class: 'split' }, lookSlot, changeSlot),
      h('div', { class: 'band' },
        sources.length ? column('Busiest visitors', link(href('sources', { window }), 'All sources'), barList(sources.map((s) => ({
          label: evidence(s.source, { max: 32 }), value: s.events, valueText: formatCount(s.events), href: href('sources', s.source),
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
      sessionsP.then((r) => {
        if (ctx.signal.aborted) return;
        grandTotal = Number(r?.total_matched) || listOf(r).length;
        field.add(listOf(r), { total: Number(r?.total_matched) || 0, ...scanOf(r) });
        paintLook(listOf(r), 'ready');
      });
      Promise.all([digestP, campaignsP, postureP]).then((r) => { if (!ctx.signal.aborted) paintChange(...r); });
    }
    sessionsP.then(async (r) => {
      let cursor = r?.next_cursor || '';
      const all = [...listOf(r)];
      for (let i = 0; cursor && i < MORE_PAGES && !ctx.signal.aborted; i++) {
        let next = null;
        try {
          next = await ctx.api.sessions(window, '', cursor, PAGE, opts);
        } catch {
          // The evidence changed under the cursor: what is drawn stands, and
          // the note already says how many of how many.
          return;
        }
        if (ctx.signal.aborted) return;
        all.push(...listOf(next));
        field.add(listOf(next));
        cursor = next?.next_cursor || '';
      }
      if (all.length > PAGE && mounted) paintLook(all, 'ready');
    });
    return { mounted: tour };
  },
};
