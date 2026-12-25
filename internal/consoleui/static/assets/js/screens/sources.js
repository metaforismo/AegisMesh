// Sources: who came, the most telling first. Each address is a row with its
// visits drawn over the window, so a steady return, a single burst and a
// visitor who is still here look different before any number is read.
//
// The server orders the whole list and pages it, so what is critical is at
// the top and every source can be reached. An older server only knows the
// ones with the most events: the page then says that is what it shows.

import { h, mount } from '../lib/dom.js';
import { href, normalizeSourceQuery, SOURCE_SORTS } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural, listJoin } from '../lib/insight.js';
import { surfaceName } from '../lib/visit.js';
import { addressScope, scopeMeta } from '../lib/address.js';
import { realKinds } from '../lib/presence.js';
import { readCoverage, readVisitors, readLocal, coveredWhen, coverageNote, localWords } from '../lib/coverage.js';
import { readMemory, seenSplit, seenBrief, unknownNote, sinceDay, memoryNotes } from '../lib/memory.js';
import { pageHead, segmented, growingTable, sevChip, sourceName, timeEl, empty, pager } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { visitStrip } from '../ui/presence.js';
import { seenNote } from '../ui/memory.js';
import { caseMark, casesOf } from '../ui/case-mark.js';
import { trackKey } from '../ui/track.js';
import renderRemembered from './remembered.js';

const PAGE = 50;
const OLD_LIMIT = 200;
const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WINDOW_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
const WHEN = { '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days' };
const SORT_WORDS = { severity: 'Severity', events: 'Events', last_seen: 'Last seen', canary_touches: 'Decoy tool calls' };
const ORDER_SAID = { severity: 'highest severity first', events: 'most events first', last_seen: 'last seen first', canary_touches: 'most decoy tool calls first' };
// Visits are listed newest first; a few pages cover most rows.
const VISIT_PAGES = 3;

// The number of sources is the server's total, never the length of a page.
export function sourcesTitle(total, listed, when) {
  if (Number.isInteger(total) && total >= listed) return total ? `${plural(total, 'source')} ${when}` : `No sources ${when}`;
  return listed ? null : `No sources ${when}`;
}

// "76 reached critical severity, 131 high": the whole window, not the page.
export function severityCounts(by) {
  const n = (k) => (Number.isInteger(by?.[k]) && by[k] > 0 ? by[k] : 0);
  const parts = [n('critical') ? `${formatCount(n('critical'))} reached critical severity` : '', n('high') ? `${formatCount(n('high'))} ${n('critical') ? 'high' : 'reached high severity'}` : ''].filter(Boolean);
  return parts.length ? `${listJoin(parts)}.` : '';
}

// Everyone, or only the ones who came for the first time. The counts are the
// server's and cover the whole window; without them there is nothing to pick.
function seenPick(split, mem, value, onChange) {
  if (!split || !(split.first + split.before) || !mem.since) return null;
  return h('select', { class: ['select', 'filterline__select'], 'aria-label': 'Been here before', on: { change: (e) => onChange(e.target.value) } },
    [['', 'Everyone'], ['first_time', `First time since ${sinceDay(mem.since)} (${formatCount(split.first)})`], ['before', `Been here before (${formatCount(split.before)})`]]
      .map(([v, text]) => h('option', { value: v, selected: v === (value || '') }, text)));
}

const isLocal = (s) => (typeof s?.locality === 'string' ? !['internet', 'unknown'].includes(s.locality) : Boolean(scopeMeta(s?.source)));

export default {
  title: 'Sources',
  async render(root, ctx) {
    let query = normalizeSourceQuery(ctx.route.query);
    if (query.scope) return renderRemembered(root, ctx, query);
    const { window, sort } = query;
    let res;
    let old = false;
    // Each older server knows less: first the question whether they had been
    // here before goes, then the order.
    for (const [q, limit, isOld] of [[query, PAGE, false], [query.seen ? { window, sort } : null, PAGE, false], [{ window }, OLD_LIMIT, true]]) {
      if (!q) continue;
      try {
        res = await ctx.api.sources(q, '', limit, { signal: ctx.signal });
        query = q;
        old = isOld;
        break;
      } catch (err) {
        if (err?.status !== 400 || isOld) throw err;
      }
    }
    const mem = readMemory(res.visitor_memory);
    const split = seenSplit(res.by_seen, mem);
    if (!mem) delete query.seen;
    // Before round 11 only the overview knew how many there are.
    const total = Number.isInteger(res.total) ? res.total : (await Promise.resolve(ctx.api.overview?.(window, { signal: ctx.signal })).catch(() => null))?.totals?.sources;
    const sources = Array.isArray(res.sources) ? [...res.sources] : [];
    const seen = new Set(sources.map((s) => s.source));
    let cursor = res.next_cursor || '';
    const cover = readCoverage(res.window_coverage);
    const end = Number.isFinite(Date.parse(res.as_of)) ? Date.parse(res.as_of) : Date.now();
    const start = end - WINDOW_MS[window];
    const go = (q) => ctx.navigate(href('sources', { ...query, ...q }));

    // ---- Visits, read after the rows are up ----
    const visits = new Map();
    const slots = new Map();
    const strip = (s) => visitStrip(visits.get(s.source) || [], { start, end, first: s.first_seen, last: s.last_seen });
    const note = h('span');
    const readVisits = async () => {
      let at = '';
      let read = 0;
      let matched = 0;
      try {
        for (let i = 0; i < VISIT_PAGES; i++) {
          const page = await ctx.api.sessions({ window }, at, 200, { signal: ctx.signal });
          const list = Array.isArray(page?.sessions) ? page.sessions : [];
          read += list.length;
          matched = Number(page?.total_matched) || read;
          for (const v of list) { if (!visits.has(v.source)) visits.set(v.source, []); visits.get(v.source).push(v); }
          at = page?.next_cursor || '';
          if (!at) break;
        }
      } catch {
        // An older server, or the evidence changed under the cursor: the
        // hairline from first to last seen still stands.
      }
      if (ctx.signal.aborted || !read) return;
      for (const s of sources) if (slots.has(s.source)) mount(slots.get(s.source), strip(s));
      note.textContent = read < matched ? `Newest ${formatCount(read)} of ${formatCount(matched)} visits drawn; a thin line is first to last seen.` : `${plural(read, 'visit')} drawn; a thin line is a source whose visits are too old to be rebuilt.`;
    };

    // Everybody who came, also those whose events are gone. The list can only
    // hold the ones with events, and says how many that is.
    const all = query.seen ? null : readVisitors(res.visitors);
    const gone = all && all.total > total ? all.total - total : 0;
    const known = all && all.total >= sources.length ? sourcesTitle(all.total, sources.length, all.period?.complete ? WHEN[window] : coveredWhen(cover, WHEN[window])) : sourcesTitle(total, sources.length, coveredWhen(cover, WHEN[window]));
    const by = severityCounts(all ? all.bySeverity : res.by_severity);
    const mine = localWords(query.seen ? readLocal(res.local) : all?.local || readLocal(res.local));
    const title = known && query.seen ? `${known}, ${query.seen === 'before' ? 'who had been here before' : `for the first time since ${sinceDay(mem.since)}`}` : known;
    // This machine and the own networks stand apart from who came from
    // outside, in the same columns; the lead links to them.
    const outside = sources.filter((s) => !isLocal(s));
    const inside = sources.filter(isLocal);
    const caseOf = new Map();
    const learnCases = (r) => { for (const s of r.sources || []) caseOf.set(s.source, casesOf(r, s.source)); };
    learnCases(res);
    const columns = [
        { label: 'Source', className: 'nowrap', lead: true, cell: (s) => [h('a', { href: href('sources', s.source), 'data-row-link': '' }, sourceName(s.source, { max: 40 })), seenNote(seenBrief(s, mem, Date.now(), new Date(start).toISOString())), caseMark(caseOf.get(s.source) || [])] },
        { label: 'Severity', cell: (s) => sevChip(s.max_severity) },
        { label: `Visits ${WHEN[window]}`, className: 'col-strip', cell: (s) => { const slot = h('span', { class: 'strip-slot' }, strip(s)); slots.set(s.source, slot); return slot; } },
        { label: 'Events and signals', num: true, className: 'col-tight', cell: (s) => formatCount(s.events) },
        { label: 'Decoy tool calls', num: true, className: 'col-tight', cell: (s) => (s.canary_invocations ? formatCount(s.canary_invocations) : h('span', { class: 'muted' }, '0')) },
        { label: 'Protocols', className: 'nowrap', cell: (s) => realKinds(s.kinds).map(surfaceName).join(', ') || '—' },
        { label: 'Last seen', className: 'nowrap', cell: (s) => timeEl(s.last_seen, { relative: true }) },
      ];
    const list = outside.length ? growingTable({ caption: `Sources, ${old ? ORDER_SAID.events : ORDER_SAID[sort]}`, columns, rows: outside }) : null;
    const nearSlot = h('div');
    const paintNear = () => {
      const machine = inside.every((s) => s.locality === 'this_machine' || addressScope(s.source) === 'loopback');
      mount(nearSlot, inside.length ? h('section', { class: ['area', 'area--table', 'near'], 'aria-labelledby': 'near-title' },
        h('div', { class: 'area__head' }, h('h2', { id: 'near-title' }, machine ? 'This machine itself' : 'This machine and your own networks')),
        h('p', { class: 'near__note' }, 'It can be a test or a health check, or something running inside that should not be. It is counted above, and never in an address file.'),
        growingTable({ caption: machine ? 'Sources on this machine' : 'Sources that are not on the internet', columns, rows: inside }).el) : null);
    };
    paintNear();
    const foot = h('div', { class: 'vrows__foot' });
    const paintFoot = () => mount(foot, old
      ? h('p', { class: 'note' }, Number.isInteger(total) && total > sources.length ? `The ${formatCount(sources.length)} with the most events, of ${formatCount(total)}. This server cannot list the others.` : '')
      : pager({
        shown: sources.length, total, hasMore: Boolean(cursor),
        onMore: async () => {
          const next = await ctx.api.sources(query, cursor, PAGE, { signal: ctx.signal });
          // After eviction a page can repeat a source; the first row stands.
          const fresh = (Array.isArray(next.sources) ? next.sources : []).filter((s) => !seen.has(s.source));
          for (const s of fresh) seen.add(s.source);
          sources.push(...fresh);
          learnCases(next);
          list?.append(fresh.filter((s) => !isLocal(s)));
          if (fresh.some(isLocal)) { inside.push(...fresh.filter(isLocal)); paintNear(); }
          cursor = next.next_cursor || '';
          paintFoot();
        },
      }));

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => go({ window: w }) }));
    mount(root,
      pageHead({
        title: title || [sourceName(sources[0].source, { max: 60 }), ` sent the most, ${plural(sources[0].events, 'event')}`],
        lead: sources.length ? [by || null, mine ? [' ', inside.length === 1 ? h('a', { href: href('sources', inside[0].source) }, `${mine[0].toUpperCase()}${mine.slice(1)}`) : `${mine[0].toUpperCase()}${mine.slice(1)}`, '.'] : null, gone ? [` ${formatCount(total)} are listed. The events of the other ${formatCount(gone)} are gone, `, h('a', { href: href('sources', { scope: 'remembered', window: window === '1h' ? '24h' : window }) }, 'but they are remembered'), '.'] : null, h('span', { class: 'page-head__qual' }, ` ${[gone ? '' : coverageNote(cover), all?.period?.note || '', query.seen ? '' : unknownNote(split, mem), 'Addresses can be spoofed or relayed.'].filter(Boolean).join(' ')}`)] : null,
        actions: [mem?.sources ? h('a', { class: 'btn', href: href('sources', { scope: 'remembered' }) }, `All ${formatCount(mem.sources)} remembered`) : null, sources.length ? downloadMenu(ctx, { label: 'Get the addresses', scope: { window }, covers: `everyone who came ${WHEN[window]}${query.seen ? ', not only the ones filtered here' : ''}` }) : null],
        about: [
          ['What a source is', 'The address a decoy saw, or the key a rule linked events by. It is not a verified identity: NAT and proxies can combine several people in one, and one person can use several.'],
          ['The order', old ? 'This server lists only the sources with the most events, so a quiet critical one may be missing. Update it to order the whole list.' : 'The server orders all of them, so the top of the list is the top of the window. By severity, the last seen come first within each level.'],
          ['Events and signals', 'What a source did, together with the signals AegisMesh wrote about it. A page of one source tells the two apart.'],
          (all?.local || readLocal(res.local)).note ? ['Addresses that are not from outside', (all?.local || readLocal(res.local)).note] : null,
          ...memoryNotes(mem),
          ['When they came', 'Each strip is the window from left to right. A line is one visit, drawn as on the Field; a thin line runs from the first to the last event where the visits themselves are too old to be rebuilt.'],
        ],
      }),
      sources.length ? [
        h('div', { class: ['field__bar', 'sources__bar'] },
          old ? null : segmented({ label: 'Order by', options: SOURCE_SORTS.map((v) => [v, SORT_WORDS[v]]), value: sort, onChange: (v) => go({ sort: v }) }),
          seenPick(split, mem, query.seen, (v) => go({ seen: v })),
          h('p', { class: 'field__note' }, note), h('div', { class: 'field__tools' }, trackKey())),
        h('div', { class: ['area', 'area--table'] }, list?.el || h('p', { class: 'quiet' }, 'Nobody from outside is in this list.'), foot), nearSlot]
        : h('div', { class: 'area' }, empty(query.seen ? 'Nobody here matches' : 'Nobody came by', '', query.seen ? h('a', { class: ['btn', 'btn--primary'], href: href('sources', { window, sort }) }, 'Show everyone') : window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('sources', { ...query, window: '7d' }) }, 'Show 7 days') : null, { art: true })));
    paintFoot();
    root.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.target.closest?.('a, button') || String(getSelection?.() ?? '')) return;
      e.target.closest?.('tr')?.querySelector('[data-row-link]')?.click();
    });
    if (sources.length && ctx.api.sessions) readVisits();
  },
};
