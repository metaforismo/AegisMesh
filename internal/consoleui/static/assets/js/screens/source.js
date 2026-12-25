// One source: everything one address did, as its visits over time. The
// drawing carries when it came and what it touched; under it each visit, then
// every event, with its pace and what it shares with others beside them.
//
// The memory knows visits whose events are gone. They stand among the others,
// without a link, and a source with nothing but those gets the same page with
// a word on what is still known and what is not.

import { h, mount } from '../lib/dom.js';
import { href, isSessionId } from '../lib/route.js';
import { formatCount, formatDateTime, formatRelative, dayLabel } from '../lib/format.js';
import { isCampaignId, plural } from '../lib/insight.js';
import { cadence, describeCadence, MIN_GAPS } from '../lib/cadence.js';
import { serverGapBins } from '../lib/catalogs.js';
import { boundsNote } from '../lib/story.js';
import { eventKey } from '../lib/origin.js';
import { surfacesText, visitBrief, readingOf, tellingClause } from '../lib/visit.js';
import { readMemory, rememberedVisits, visitSeen, onDay, memoryNotes } from '../lib/memory.js';
import { readingTally, realKinds, realSensors } from '../lib/presence.js';
import { pageHead, kv, sevChip, evidence, scopeChip, empty, pager, chipList, timeEl } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { scopeMeta } from '../lib/address.js';
import { readCoverage, coveredWhen, coverageNote } from '../lib/coverage.js';
import { trackGlyph, trackKey, carryGlyph } from '../ui/track.js';
import { visitsView } from '../ui/presence.js';
import { eventLog } from '../ui/eventlog.js';
import { seenNote } from '../ui/memory.js';
import { caseLines, casesOf } from '../ui/case-mark.js';
import { originContext, ruleChips } from './shared.js';

const FIRST_PAGE = 200;
const PAGE = 50;
const LISTED = 8;
const MOST = 16;
const sessionHref = (id) => href('sessions', id);
const side = (title, ...body) => h('section', { class: 'side' }, h('h2', null, title), body);

function visitRow(s) {
  const r = readingOf(s);
  const kept = isSessionId(s.id);
  return h('li', { class: 'vrow', 'data-visit-row': '' }, h(kept ? 'a' : 'div', { class: 'vrow__link', href: kept ? sessionHref(s.id) : null },
    trackGlyph(s),
    h('span', { class: 'vrow__main' }, h('span', { class: 'vrow__when-main', title: formatDateTime(s.first_seen) }, formatRelative(s.last_seen)), h('span', { class: 'vrow__facts' }, visitBrief(s)),
      kept ? null : h('span', { class: 'vrow__facts' }, [tellingClause(s.rule_ids), 'Summary only'].filter(Boolean).join('. '))),
    h('span', { class: 'vrow__side' }, sevChip(s.max_severity), r.key === 'plain' && !s.unread ? null : h('span', { class: 'vrow__when' }, r.phrase))));
}

const overlap = (a, b) => Date.parse(a.first_seen) <= Date.parse(b.last_seen) && Date.parse(b.first_seen) <= Date.parse(a.last_seen);
// The visits that can still be read, and the remembered ones besides them.
export function allVisits(sessions, remembered) {
  return [...sessions, ...remembered.filter((v) => !sessions.some((s) => (v.id && s.id === v.id) || overlap(s, v)))].sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen));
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

// An address the console would remember had it come: an answer, not an error.
function neverCame(key, since) {
  return [
    pageHead({
      crumbs: [['Sources', '#/sources'], ['Source', null]],
      title: [evidence(key, { max: 80 }), ` was not seen since ${onDay(since).replace(/^on /, '')}`],
      lead: [scopeChip(scopeMeta(key)), h('span', null, 'The console remembers every address since then, and this one is not among them.')],
    }),
    h('div', { class: ['area', 'nevercame'] },
      h('p', null, `The memory begins ${formatDateTime(since)}. Whether the address came before that is not known here.`),
      h('p', null, 'It says nothing about your other systems: search their logs for the address too.'),
      h('div', { class: 'btn-row' }, h('a', { class: 'btn', href: '#/sources' }, 'All sources')))];
}

export default {
  title: 'Source',
  async render(root, ctx) {
    const key = ctx.route.params.source;
    ctx.setTitle?.(key);
    let never = '';
    const [res, origin, vis] = await Promise.all([
      Promise.resolve(ctx.api.source(key, '', FIRST_PAGE, { signal: ctx.signal })).catch((err) => { if (err?.status === 404 && err.notSeenSince) { never = err.notSeenSince; return null; } throw err; }),
      originContext(ctx),
      Promise.resolve(ctx.api.sessions?.({ window: '7d', source: key }, '', 200, { signal: ctx.signal })).catch(() => null),
    ]);
    if (never) { mount(root, neverCame(key, never)); return undefined; }
    const s = res.source || {};
    const rows = Array.isArray(res.events) ? res.events : [];
    const mem = readMemory(res.visitor_memory);
    const m = mem && res.memory && typeof res.memory === 'object' ? res.memory : null;
    const visits = allVisits(Array.isArray(vis?.sessions) ? vis.sessions : [], rememberedVisits(m, key));
    const made = Number(m?.visits) || Number(vis?.total_matched) || visits.length;
    // Nothing of it is left in the console's copy of the events.
    const gone = Boolean(m) && res.figures_from === 'memory';
    const total = Number(m?.events) || Number(s.events) || rows.length;
    const held = Number.isInteger(res.indexed_events) ? res.indexed_events : total;

    const signals = Number((m || s).signals) || 0;
    const did = Math.max(0, total - signals);
    const wrote = signals ? `, and ${plural(signals, 'signal')} AegisMesh wrote about ${did === 1 ? 'it' : 'them'}` : '';

    // ---- The answer: how often it came, else how much it sent ----
    const since = s.first_seen ? dayLabel(s.first_seen) : '';
    const sinceText = !since ? '' : since === 'Today' || since === 'Yesterday' ? ` since ${since.toLowerCase()}` : ` since ${since}`;
    const cover = m ? null : readCoverage(vis?.window_coverage);
    const often = m ? (made === 1 ? ` made one visit, ${onDay(m.first_seen)}` : ` made ${m.visits_approximate ? 'about ' : ''}${plural(made, 'visit')}${dayLabel(m.first_seen) === 'Today' ? ' today' : ` since ${onDay(m.first_seen).replace(/^on /, '')}`}`) : '';
    const when = coveredWhen(cover, 'in the last 7 days');
    const title = m ? [evidence(key, { max: 80 }), often] : made ? [evidence(key, { max: 80 }), ` made ${plural(made, 'visit')} ${when}`] : total ? [evidence(key, { max: 80 }), ` sent ${plural(did, 'event')}${sinceText}`] : ['Nothing to read from ', evidence(key, { max: 80 })];

    // ---- The drawing ----
    let drawing = null;
    if (visits.length) {
      const firsts = visits.map((v) => Date.parse(v.first_seen)).filter(Number.isFinite);
      const lasts = visits.map((v) => Date.parse(v.last_seen)).filter(Number.isFinite);
      const a = Math.min(...firsts);
      const b = Math.max(...lasts);
      const pad = Math.max(30e3, (b - a) * 0.02);
      drawing = h('section', { class: 'presence-wrap', 'aria-label': 'When it came, drawn' },
        h('div', { class: 'field__bar' }, h('p', { class: 'field__note' }, visits.length < made ? `Newest ${formatCount(visits.length)} of ${formatCount(made)} visits drawn.` : made === 1 ? (m ? 'Its only visit.' : 'Its only visit in this time.') : `All ${formatCount(made)} drawn, from ${formatRelative(new Date(a).toISOString())} to ${formatRelative(new Date(b).toISOString())}.`), h('div', { class: 'field__tools' }, trackKey())),
        visitsView(visits, { start: a - pad, end: b + pad, sessionHref }));
    }
    const tally = readingTally(visits);
    const read = [[tally.agent, 'as a possible AI agent'], [tally.auto, 'as automated'], [tally.person, 'as a person']].filter(([n]) => n).map(([n, w], i) => `${formatCount(n)}${i ? '' : n === 1 ? ' reads' : ' read'} ${w}`);
    const gap = made - visits.length;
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
        lead: total ? [sevChip(s.max_severity), scopeChip(scopeMeta(key)), m ? h('span', null, `${plural(did, 'event')} in all on ${surfacesText(realKinds(m.kinds))}${wrote}. ${held < total && !gone ? `The last ${formatCount(held)} can still be opened. ` : ''}Last seen ${formatRelative(m.last_seen)}.`) : h('span', null, `${plural(did, 'event')} on ${surfacesText(realKinds(s.kinds))}${sinceText}${wrote}. Last seen ${formatRelative(s.last_seen)}.`), seenNote(res.latest_visit?.seen === 'first_time' ? visitSeen(res.latest_visit, mem) : null), h('span', { class: 'page-head__qual' }, ` ${[coverageNote(cover), 'An address as recorded, not an identity.'].filter(Boolean).join(' ')}`)] : null,
        actions: gone ? [] : [total ? downloadMenu(ctx, { label: 'Get its files', scope: { source: key }, covers: 'this source', source: key }) : null, h('a', { class: 'btn', href: href('events', { source: key }) }, 'All its events')],
        about: [
          ['Who this is', 'The value is what the decoys recorded, and whoever sent it can influence it. NAT and proxies can combine several people in one address, and one person can use several.'],
          scopeMeta(key) ? [scopeMeta(key).label, scopeMeta(key).title] : null,
          ['Its visits', `What it did, split where it went quiet for more than 30 minutes. They are rebuilt from the newest events. ${m ? 'Older ones are remembered as a summary: when, where, how severe and which rules fired, without the steps.' : 'So older visits may be missing.'}`],
          ...memoryNotes(mem),
          ['Pace', 'Short, regular gaps are typical of scripts and agent tool loops; irregular ones of people. What AegisMesh wrote itself is left out. Clock precision can shape the shortest gaps. It is an observation, not a verdict.'],
          vis?.bounds ? ['What it is built from', boundsNote(vis.bounds)] : null,
        ],
      }),
      gone ? h('section', { class: ['area', 'gone'], 'aria-labelledby': 'gone-title' },
        h('div', { class: 'area__head' }, h('h2', { id: 'gone-title' }, 'Its events can no longer be opened here')),
        h('p', null, 'They have left the console’s copy in memory. Still known is a summary of each visit: when, on which decoys, how severe, which rules fired and how it read. What was sent, step by step, is not.'),
        h('p', null, 'The evidence may still be on disk. On this node, ', h('code', null, 'aegismesh inspect list --data-dir DIR --limit 1000'), ' lists the newest events with their addresses.')) : null,
      caseLines(casesOf(res, key)),
      drawing,
      h('div', { class: 'story-layout' },
        h('div', { class: 'source-main' },
          visits.length ? h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'visits-title' },
            h('div', { class: 'area__head' }, h('h2', { id: 'visits-title' }, 'Visits'), made > LISTED && !m ? h('a', { href: href('sessions', { source: key, window: '7d' }) }, `All ${formatCount(made)}`) : null),
            h('ol', { class: 'vrows' }, visits.slice(0, m ? MOST : LISTED).map(visitRow)),
            m && gap > 0 ? h('p', { class: ['note', 'vrows__foot'] }, `Of ${gap === 1 ? 'one more visit' : `${formatCount(gap)} more visits`} only the number is kept.`) : null) : null,
          gone ? null : h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'events-title' },
            h('div', { class: 'area__head' }, h('h2', { id: 'events-title' }, 'Events')),
            log ? [log.el, pagerSlot] : empty('No events to read', 'They may have aged out of memory. Older evidence stays on disk.', null, { art: true }))),
        h('div', { class: 'story-side' },
          visits.length ? side('How its visits read', h('p', null, read.length ? `Of ${formatCount(tally.total)}, ${read.join(', ')}.` : 'No clear reading.'), h('p', { class: 'note' }, 'A reading, not a verdict.')) : null,
          camps.length ? side('Same steps as others', h('ul', { class: 'plain-list' }, camps.slice(0, 6).map((id) => {
            const label = h('span', null, 'A campaign');
            Promise.resolve(ctx.api.campaign?.(id, { signal: ctx.signal })).then((c) => { if (c?.label) mount(label, evidence(c.label, { max: 80 })); }).catch(() => {});
            return h('li', null, h('a', { href: href('campaigns', id) }, label));
          }))) : null,
          gone ? null : side('Pace', paceSlot),
          side('Details', kv([
            ['Decoy tool calls', formatCount((m || s).canary_invocations)],
            ['Signals AegisMesh wrote', formatCount(signals)],
            m?.rule_ids?.length ? ['Rules', h('span', { class: 'chip-row' }, ruleChips(m.rule_ids, undefined, { max: 14 }))] : null,
            ['Decoys', chipList(realSensors(m || s), { max: 12 })],
            ['First seen', timeEl((m || s).first_seen)],
            ['Last seen', timeEl((m || s).last_seen)],
          ])))));
    carryGlyph(root);
  },
};
