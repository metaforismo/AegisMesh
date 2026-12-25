// One source: everything one address did, as its visits over time. The
// drawing carries when it came and what it touched; under it each visit, then
// every event, with its pace and what it shares with others beside them.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatDateTime, formatRelative, dayLabel } from '../lib/format.js';
import { isCampaignId, plural } from '../lib/insight.js';
import { cadence, describeCadence, MIN_GAPS } from '../lib/cadence.js';
import { serverGapBins } from '../lib/catalogs.js';
import { boundsNote } from '../lib/story.js';
import { eventKey } from '../lib/origin.js';
import { surfacesText, visitBrief, readingOf } from '../lib/visit.js';
import { readingTally, realKinds, realSensors } from '../lib/presence.js';
import { pageHead, kv, sevChip, evidence, scopeChip, empty, pager, chipList, timeEl } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { scopeMeta } from '../lib/address.js';
import { readCoverage, coveredWhen, coverageNote } from '../lib/coverage.js';
import { trackGlyph, trackKey, carryGlyph } from '../ui/track.js';
import { visitsView } from '../ui/presence.js';
import { eventLog } from '../ui/eventlog.js';
import { originContext } from './shared.js';

const FIRST_PAGE = 200;
const PAGE = 50;
const LISTED = 8;
const sessionHref = (id) => href('sessions', id);
const side = (title, ...body) => h('section', { class: 'side' }, h('h2', null, title), body);

function visitRow(s) {
  const r = readingOf(s);
  return h('li', { class: 'vrow', 'data-visit-row': '' }, h('a', { class: 'vrow__link', href: sessionHref(s.id) },
    trackGlyph(s),
    h('span', { class: 'vrow__main' }, h('span', { class: 'vrow__when-main', title: formatDateTime(s.first_seen) }, formatRelative(s.last_seen)), h('span', { class: 'vrow__facts' }, visitBrief(s))),
    h('span', { class: 'vrow__side' }, sevChip(s.max_severity), r.key === 'plain' ? null : h('span', { class: 'vrow__when' }, r.phrase))));
}

// Gaps between events by length. The server's histogram covers every kept
// event; without it the loaded ones are measured here, and it says so.
function paceView(rows, srv) {
  // Signals carry the time AegisMesh wrote them, not the visitor's pace.
  const c = cadence(rows.filter((e) => e.classification !== 'correlation_signal').map((e) => e.time));
  const from = srv && srv.gaps > 0 ? { bins: srv.bins, peak: srv.peak, all: true } : c.gaps ? { bins: c.bins, peak: c.peak, all: false } : null;
  if (!from) return h('p', { class: 'quiet' }, 'Two events are needed to measure a gap.');
  const max = Math.max(1, ...from.bins.map((b) => b.count));
  return [
    h('ol', { class: 'cadence', 'aria-label': 'Number of gaps between events, by length' }, from.bins.map((b, i) => {
      const fill = h('span', { class: 'cadence__fill' });
      fill.style.transform = `scaleY(${(b.count / max).toFixed(4)})`;
      return h('li', { class: ['cadence__col', i === from.peak ? 'is-peak' : ''] },
        h('span', { class: 'cadence__bar', 'aria-hidden': 'true' }, fill), h('span', { class: 'cadence__count' }, formatCount(b.count)),
        h('span', { class: 'cadence__label' }, b.label, i === from.peak ? h('span', { class: 'visually-hidden' }, ' (most gaps)') : null));
    })),
    h('p', { class: 'note' }, describeCadence(c) || `Fewer than ${MIN_GAPS} gaps: too few to describe.`, ` ${from.all ? `Bars cover every kept event${c.events < srv.gaps + 1 ? `, the sentence the newest ${formatCount(c.events)}` : ''}.` : `From ${plural(c.events, 'loaded event')}.`}`)];
}

export default {
  title: 'Source',
  async render(root, ctx) {
    const key = ctx.route.params.source;
    ctx.setTitle?.(key);
    const [res, origin, vis] = await Promise.all([
      ctx.api.source(key, '', FIRST_PAGE, { signal: ctx.signal }),
      originContext(ctx),
      Promise.resolve(ctx.api.sessions?.({ window: '7d', source: key }, '', 200, { signal: ctx.signal })).catch(() => null),
    ]);
    const s = res.source || {};
    const rows = Array.isArray(res.events) ? res.events : [];
    const visits = Array.isArray(vis?.sessions) ? vis.sessions : [];
    const made = Number(vis?.total_matched) || visits.length;
    const total = Number(s.events) || rows.length;

    // ---- The answer: how often it came, else how much it sent ----
    const since = s.first_seen ? dayLabel(s.first_seen) : '';
    const sinceText = !since ? '' : since === 'Today' || since === 'Yesterday' ? ` since ${since.toLowerCase()}` : ` since ${since}`;
    const cover = readCoverage(vis?.window_coverage);
    const when = coveredWhen(cover, 'in the last 7 days');
    const title = made ? [evidence(key, { max: 80 }), ` made ${plural(made, 'visit')} ${when}`] : total ? [evidence(key, { max: 80 }), ` sent ${plural(total, 'event')}${sinceText}`] : ['Nothing to read from ', evidence(key, { max: 80 })];

    // ---- The drawing ----
    let drawing = null;
    if (visits.length) {
      const firsts = visits.map((v) => Date.parse(v.first_seen)).filter(Number.isFinite);
      const lasts = visits.map((v) => Date.parse(v.last_seen)).filter(Number.isFinite);
      const a = Math.min(...firsts);
      const b = Math.max(...lasts);
      const pad = Math.max(30e3, (b - a) * 0.02);
      drawing = h('section', { class: 'presence-wrap', 'aria-label': 'When it came, drawn' },
        h('div', { class: 'field__bar' }, h('p', { class: 'field__note' }, visits.length < made ? `Newest ${formatCount(visits.length)} of ${formatCount(made)} visits drawn.` : made === 1 ? 'Its only visit in this time.' : `All ${formatCount(made)} drawn, from ${formatRelative(new Date(a).toISOString())} to ${formatRelative(new Date(b).toISOString())}.`), h('div', { class: 'field__tools' }, trackKey())),
        visitsView(visits, { start: a - pad, end: b + pad, sessionHref }));
    }
    const tally = readingTally(visits);
    const read = [[tally.agent, 'as a possible AI agent'], [tally.auto, 'as automated'], [tally.person, 'as a person']].filter(([n]) => n).map(([n, w], i) => `${formatCount(n)}${i ? '' : n === 1 ? ' reads' : ' read'} ${w}`);
    const camps = [...new Set(visits.map((v) => v.campaign_id).filter(isCampaignId))];

    // ---- Every event ----
    let cursor = res.next_cursor || '';
    const seen = new Set(rows.map(eventKey));
    const log = rows.length ? eventLog(rows, { label: 'Events from this source, newest first', origin: origin.accepting || 'auto', source: false }) : null;
    const pagerSlot = h('div', { class: 'vrows__foot' });
    const paceSlot = h('div');
    const srv = serverGapBins(res.inter_arrival);
    const paint = () => {
      mount(paceSlot, paceView(rows, srv));
      mount(pagerSlot, pager({
        shown: rows.length, total: s.events, hasMore: Boolean(cursor),
        onMore: async () => {
          const next = await ctx.api.source(key, cursor, PAGE, { signal: ctx.signal });
          const fresh = (next.events || []).filter((ev) => !seen.has(eventKey(ev)));
          for (const ev of fresh) { seen.add(eventKey(ev)); rows.push(ev); }
          log?.append(fresh);
          cursor = next.next_cursor || '';
          paint();
        },
      }));
    };
    paint();

    mount(root,
      pageHead({
        crumbs: [['Sources', '#/sources'], ['Source', null]],
        title,
        lead: total ? [sevChip(s.max_severity), scopeChip(scopeMeta(key)), h('span', null, `${plural(total, 'event')} on ${surfacesText(realKinds(s.kinds))}${sinceText}. Last seen ${formatRelative(s.last_seen)}.`), h('span', { class: 'page-head__qual' }, ` ${[coverageNote(cover), 'An address as recorded, not an identity.'].filter(Boolean).join(' ')}`)] : null,
        actions: [total ? downloadMenu(ctx, { label: 'Get its files', scope: { source: key }, covers: 'this source', source: key }) : null, h('a', { class: 'btn', href: href('events', { source: key }) }, 'All its events')],
        about: [
          ['Who this is', 'The value is what the decoys recorded, and whoever sent it can influence it. NAT and proxies can combine several people in one address, and one person can use several.'],
          scopeMeta(key) ? [scopeMeta(key).label, scopeMeta(key).title] : null,
          ['Its visits', 'What it did, split where it went quiet for more than 30 minutes. They are rebuilt from the newest events, so older visits may be missing.'],
          ['Pace', 'Short, regular gaps are typical of scripts and agent tool loops; irregular ones of people. What AegisMesh wrote itself is left out. Clock precision can shape the shortest gaps. It is an observation, not a verdict.'],
          vis?.bounds ? ['What it is built from', boundsNote(vis.bounds)] : null,
        ],
      }),
      drawing,
      h('div', { class: 'story-layout' },
        h('div', { class: 'source-main' },
          visits.length ? h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'visits-title' },
            h('div', { class: 'area__head' }, h('h2', { id: 'visits-title' }, 'Visits'), made > LISTED ? h('a', { href: href('sessions', { source: key, window: '7d' }) }, `All ${formatCount(made)}`) : null),
            h('ol', { class: 'vrows' }, visits.slice(0, LISTED).map(visitRow))) : null,
          h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'events-title' },
            h('div', { class: 'area__head' }, h('h2', { id: 'events-title' }, 'Events')),
            log ? [log.el, pagerSlot] : empty('No events to read', 'They may have aged out of memory. Older evidence stays on disk.', null, { art: true }))),
        h('div', { class: 'story-side' },
          visits.length ? side('How its visits read', h('p', null, read.length ? `Of ${formatCount(tally.total)}, ${read.join(', ')}.` : 'No clear reading.'), h('p', { class: 'note' }, 'A reading, not a verdict.')) : null,
          camps.length ? side('Same steps as others', h('ul', { class: 'plain-list' }, camps.slice(0, 6).map((id) => {
            const label = h('span', null, 'A campaign');
            Promise.resolve(ctx.api.campaign?.(id, { signal: ctx.signal })).then((c) => { if (c?.label) mount(label, evidence(c.label, { max: 80 })); }).catch(() => {});
            return h('li', null, h('a', { href: href('campaigns', id) }, label));
          }))) : null,
          side('Pace', paceSlot),
          side('Details', kv([
            ['Decoy tool calls', formatCount(s.canary_invocations)],
            ['Linked by rules', formatCount(s.signals)],
            ['Decoys', chipList(realSensors(s), { max: 12 })],
            ['First seen', timeEl(s.first_seen)],
            ['Last seen', timeEl(s.last_seen)],
          ])))));
    carryGlyph(root);
  },
};
