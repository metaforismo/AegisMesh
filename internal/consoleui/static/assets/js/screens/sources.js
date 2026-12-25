// Sources: who came, the most telling first. Each address is a row with its
// visits drawn over the window, so a steady return, a single burst and a
// visitor who is still here look different before any number is read.
//
// The server orders the whole list and pages it, so what is critical is at
// the top and every source can be reached. An older server only knows the
// ones with the most events: the page then says that is what it shows.

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow, normalizeSourceSort, SOURCE_SORTS } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural, listJoin } from '../lib/insight.js';
import { surfaceName } from '../lib/visit.js';
import { realKinds } from '../lib/presence.js';
import { readCoverage, coveredWhen, coverageNote } from '../lib/coverage.js';
import { pageHead, segmented, growingTable, sevChip, sourceName, timeEl, empty, pager } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { visitStrip } from '../ui/presence.js';
import { trackKey } from '../ui/track.js';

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

export default {
  title: 'Sources',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const sort = normalizeSourceSort(ctx.route.query.sort);
    const query = { window, sort };
    let res;
    let old = false;
    try {
      res = await ctx.api.sources(query, '', PAGE, { signal: ctx.signal });
    } catch (err) {
      if (err?.status !== 400) throw err;
      old = true;
      res = await ctx.api.sources({ window }, '', OLD_LIMIT, { signal: ctx.signal });
    }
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

    const known = sourcesTitle(total, sources.length, coveredWhen(cover, WHEN[window]));
    const by = severityCounts(res.by_severity);
    const list = sources.length ? growingTable({
      caption: `Sources, ${old ? ORDER_SAID.events : ORDER_SAID[sort]}`,
      columns: [
        { label: 'Source', className: 'nowrap', lead: true, cell: (s) => h('a', { href: href('sources', s.source), 'data-row-link': '' }, sourceName(s.source, { max: 40 })) },
        { label: 'Severity', cell: (s) => sevChip(s.max_severity) },
        { label: `Visits ${WHEN[window]}`, className: 'col-strip', cell: (s) => { const slot = h('span', { class: 'strip-slot' }, strip(s)); slots.set(s.source, slot); return slot; } },
        { label: 'Events', num: true, cell: (s) => formatCount(s.events) },
        { label: 'Decoy tool calls', num: true, cell: (s) => (s.canary_invocations ? formatCount(s.canary_invocations) : h('span', { class: 'muted' }, '0')) },
        { label: 'Protocols', className: 'nowrap', cell: (s) => realKinds(s.kinds).map(surfaceName).join(', ') || '—' },
        { label: 'Last seen', className: 'nowrap', cell: (s) => timeEl(s.last_seen, { relative: true }) },
      ],
      rows: sources,
    }) : null;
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
          list.append(fresh);
          cursor = next.next_cursor || '';
          paintFoot();
        },
      }));

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => go({ window: w }) }));
    mount(root,
      pageHead({
        title: known || [sourceName(sources[0].source, { max: 60 }), ` sent the most, ${plural(sources[0].events, 'event')}`],
        lead: sources.length ? [by || null, h('span', { class: 'page-head__qual' }, ` ${[coverageNote(cover), 'Addresses can be spoofed or relayed.'].filter(Boolean).join(' ')}`)] : null,
        actions: [sources.length ? downloadMenu(ctx, { label: 'Get the addresses', scope: { window }, covers: `everyone who came ${WHEN[window]}`, wide: true }) : null],
        about: [
          ['What a source is', 'The address a decoy saw, or the key a rule linked events by. It is not a verified identity: NAT and proxies can combine several people in one, and one person can use several.'],
          ['The order', old ? 'This server lists only the sources with the most events, so a quiet critical one may be missing. Update it to order the whole list.' : 'The server orders all of them, so the top of the list is the top of the window. By severity, the last seen come first within each level.'],
          ['When they came', 'Each strip is the window from left to right. A line is one visit, drawn as on the Field; a thin line runs from the first to the last event where the visits themselves are too old to be rebuilt.'],
        ],
      }),
      sources.length ? [
        h('div', { class: ['field__bar', 'sources__bar'] },
          old ? null : segmented({ label: 'Order by', options: SOURCE_SORTS.map((v) => [v, SORT_WORDS[v]]), value: sort, onChange: (v) => go({ sort: v }) }),
          h('p', { class: 'field__note' }, note), h('div', { class: 'field__tools' }, trackKey())),
        h('div', { class: ['area', 'area--table'] }, list.el, foot)]
        : h('div', { class: 'area' }, empty('Nobody came by', '', window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('sources', { ...query, window: '7d' }) }, 'Show 7 days') : null, { art: true })));
    paintFoot();
    root.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.target.closest?.('a, button') || String(getSelection?.() ?? '')) return;
      e.target.closest?.('tr')?.querySelector('[data-row-link]')?.click();
    });
    if (sources.length && ctx.api.sessions) readVisits();
  },
};
