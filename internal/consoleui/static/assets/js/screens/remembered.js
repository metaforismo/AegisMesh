// Everybody the console remembers, whether or not their events can still be
// read. The figures are totals since counting began, not of a period, and
// the page says so: they are the memory's and never stand beside the
// figures of a window.

import { h, mount } from '../lib/dom.js';
import { href, REMEMBERED_SORTS } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { readMemory, memoryNotes, sinceDay, memoryTrouble } from '../lib/memory.js';
import { pageHead, segmented, growingTable, sevChip, sourceName, timeEl, empty, pager } from '../ui/components.js';
import { visitStrip } from '../ui/presence.js';
import { olderServer } from './campaigns.js';

const PAGE = 50;
const WINDOWS = [['24h', '24h'], ['7d', '7d'], ['30d', '30d'], ['90d', '90d'], ['all', 'All']];
const WHEN = { '24h': 'here in the last 24 hours', '7d': 'here in the last 7 days', '30d': 'here in the last 30 days', '90d': 'here in the last 90 days' };
const SORT_WORDS = { last_seen: 'Last visit', first_seen: 'First visit', visits: 'Most visits', severity: 'Severity', events: 'Events' };
const ORDER_SAID = { last_seen: 'latest visit first', first_seen: 'latest first visit first', visits: 'most visits first', severity: 'highest severity first', events: 'most events first' };

export default async function renderRemembered(root, ctx, query) {
  const back = h('a', { class: 'btn', href: href('sources') }, 'Who came lately');
  const none = () => mount(root, pageHead({ title: 'Remembered visitors', crumbs: [['Sources', href('sources')], ['Remembered', null]] }),
    olderServer('a memory of visitors', 'It is switched off, or the server is older than the console. The sources of the last 7 days work as before.', back));
  let res;
  try {
    res = await ctx.api.sources(query, '', PAGE, { signal: ctx.signal });
  } catch (err) {
    if (err?.status !== 400) throw err;
    none();
    return;
  }
  const mem = readMemory(res.visitor_memory);
  if (!mem || res.scope !== 'remembered') { none(); return; }
  const sources = Array.isArray(res.sources) ? [...res.sources] : [];
  const had = new Set(sources.map((s) => s.source));
  let cursor = res.next_cursor || '';
  const total = Number.isInteger(res.total) ? res.total : sources.length;
  const end = Number.isFinite(Date.parse(res.as_of)) ? Date.parse(res.as_of) : Date.now();
  const start = Date.parse(mem.countingSince || mem.since) || end - 7 * 86400e3;
  const go = (q) => ctx.navigate(href('sources', { ...query, ...q }));

  const list = sources.length ? growingTable({
    caption: `Remembered visitors, ${ORDER_SAID[query.sort]}`,
    columns: [
      { label: 'Source', className: 'nowrap', lead: true, cell: (s) => [h('a', { href: href('sources', s.source), 'data-row-link': '' }, sourceName(s.source, { max: 40 })), s.indexed_events ? null : h('span', { class: ['note', 'cell-note'] }, 'Summary only')] },
      { label: 'Highest severity', cell: (s) => sevChip(s.max_severity) },
      { label: `From first to last, since ${sinceDay(mem.countingSince || mem.since)}`, className: 'col-strip', cell: (s) => h('span', { class: 'strip-slot' }, visitStrip([], { start, end, first: s.first_seen, last: s.last_seen, ends: true })) },
      { label: 'Visits', num: true, cell: (s) => `${s.memory?.visits_approximate ? 'about ' : ''}${formatCount(s.memory?.visits)}` },
      { label: 'Events and signals', num: true, cell: (s) => formatCount(s.events) },
      { label: 'First visit', className: 'nowrap', cell: (s) => timeEl(s.first_seen, { relative: true }) },
      { label: 'Last seen', className: 'nowrap', cell: (s) => timeEl(s.last_seen, { relative: true }) },
    ],
    rows: sources,
  }) : null;
  const foot = h('div', { class: 'vrows__foot' });
  const paintFoot = () => mount(foot, pager({
    shown: sources.length, total, hasMore: Boolean(cursor),
    onMore: async () => {
      const next = await ctx.api.sources(query, cursor, PAGE, { signal: ctx.signal });
      const fresh = (Array.isArray(next.sources) ? next.sources : []).filter((s) => !had.has(s.source));
      for (const s of fresh) had.add(s.source);
      sources.push(...fresh);
      list.append(fresh);
      cursor = next.next_cursor || '';
      paintFoot();
    },
  }));

  ctx.tools?.(segmented({ label: 'Last here', options: WINDOWS, value: query.window, onChange: (w) => go({ window: w }) }));
  mount(root,
    pageHead({
      crumbs: [['Sources', href('sources')], ['Remembered', null]],
      title: query.window === 'all' ? `${plural(total, 'visitor')} remembered since ${sinceDay(mem.countingSince || mem.since)}` : `${plural(total, 'remembered visitor')} ${WHEN[query.window]}`,
      lead: [h('span', null, 'Totals of everything each of them did, also where the events can no longer be opened.'), memoryTrouble(mem) ? h('span', { class: 'page-head__qual' }, ` ${memoryTrouble(mem)} `, h('a', { href: href('posture') }, 'What to do about it')) : null],
      about: [
        ...memoryNotes(mem),
        ['The figures', 'They cover all visits of an address since counting began, whatever period is chosen above. The period only selects by the last visit. They already include what the other pages show, so do not add them up.'],
        ['“Summary only”', 'The events have left the console’s copy in memory. When, where, how severe and which rules fired is still known; the steps are not. The evidence may still be on disk.'],
        mem.unattributed ? ['Left out', `${plural(mem.unattributed, 'event')} had no address to remember.`] : null,
      ].filter(Boolean),
    }),
    sources.length ? [
      h('div', { class: ['field__bar', 'sources__bar'] },
        segmented({ label: 'Order by', options: REMEMBERED_SORTS.map((v) => [v, SORT_WORDS[v]]), value: query.sort, onChange: (v) => go({ sort: v }) }),
        h('p', { class: 'field__note' }, 'A line runs from the first visit to the last.')),
      h('div', { class: ['area', 'area--table'] }, list.el, foot)]
      : h('div', { class: 'area' }, empty('Nobody was last here in this period', '', h('a', { class: ['btn', 'btn--primary'], href: href('sources', { scope: 'remembered' }) }, 'Show all'), { art: true })));
  paintFoot();
  root.addEventListener('click', (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.target.closest?.('a, button') || String(getSelection?.() ?? '')) return;
    e.target.closest?.('tr')?.querySelector('[data-row-link]')?.click();
  });
}
