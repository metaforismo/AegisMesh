// Sources: who comes most, and when. Each address is a row with its visits
// drawn over the window, so a steady return, a single burst and a visitor who
// is still here look different before any number is read.

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { severityRank } from '../lib/taxonomy.js';
import { timeValue } from '../lib/tablesort.js';
import { plural } from '../lib/insight.js';
import { surfaceName } from '../lib/visit.js';
import { realKinds } from '../lib/presence.js';
import { pageHead, segmented, table, sevChip, evidence, timeEl, empty } from '../ui/components.js';
import { visitStrip } from '../ui/presence.js';
import { trackKey } from '../ui/track.js';

const LIMITS = ['50', '200'];
const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WINDOW_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
const WHEN = { '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days' };
// Visits are listed newest first; a few pages cover most rows.
const VISIT_PAGES = 3;

// The number of sources is the overview's total. The list is only the top of
// it, so its length is never called a total.
export function sourcesTitle(total, listed, window) {
  if (Number.isInteger(total) && total >= listed) return total ? `${plural(total, 'source')} in ${WHEN[window]}` : `No sources in ${WHEN[window]}`;
  return listed ? null : `No sources in ${WHEN[window]}`;
}

export default {
  title: 'Sources',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const limit = LIMITS.includes(ctx.route.query.limit) ? ctx.route.query.limit : '50';
    const [res, ov] = await Promise.all([
      ctx.api.sources(window, Number(limit), { signal: ctx.signal }),
      Promise.resolve(ctx.api.overview?.(window, { signal: ctx.signal })).catch(() => null),
    ]);
    const sources = Array.isArray(res.sources) ? res.sources : [];
    const total = ov?.totals?.sources;
    const end = Number.isFinite(Date.parse(ov?.generated_at)) ? Date.parse(ov.generated_at) : Date.now();
    const start = end - WINDOW_MS[window];
    const go = (q) => ctx.navigate(href('sources', { window, limit: limit === '50' ? '' : limit, ...q }));

    // ---- Visits, read after the rows are up ----
    const visits = new Map();
    const slots = new Map();
    const strip = (s) => visitStrip(visits.get(s.source) || [], { start, end, first: s.first_seen, last: s.last_seen });
    const note = h('span');
    const readVisits = async () => {
      let cursor = '';
      let read = 0;
      let matched = 0;
      try {
        for (let i = 0; i < VISIT_PAGES; i++) {
          const page = await ctx.api.sessions(window, '', cursor, 200, { signal: ctx.signal });
          const list = Array.isArray(page?.sessions) ? page.sessions : [];
          read += list.length;
          matched = Number(page?.total_matched) || read;
          for (const v of list) { if (!visits.has(v.source)) visits.set(v.source, []); visits.get(v.source).push(v); }
          cursor = page?.next_cursor || '';
          if (!cursor) break;
        }
      } catch {
        // An older server, or the evidence changed under the cursor: the
        // hairline from first to last seen still stands.
      }
      if (ctx.signal.aborted || !read) return;
      for (const s of sources) if (slots.has(s.source)) mount(slots.get(s.source), strip(s));
      note.textContent = read < matched ? `Newest ${formatCount(read)} of ${formatCount(matched)} visits drawn; a thin line is first to last seen.` : `${plural(read, 'visit')} drawn.`;
    };

    const top = sources[0];
    const known = sourcesTitle(total, sources.length, window);
    const busiest = top ? [h('a', { class: 'lead-link', href: href('sources', top.source) }, evidence(top.source, { max: 48 }), ' sent the most, ', h('strong', null, plural(top.events, 'event'))), '.'] : null;
    const cut = Number.isInteger(total) ? total > sources.length : sources.length >= Number(limit);
    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => go({ window: w }) }));
    mount(root,
      pageHead({
        title: known || [evidence(top.source, { max: 60 }), ` sent the most, ${plural(top.events, 'event')}`],
        lead: sources.length ? [known ? busiest : null, h('span', { class: 'page-head__qual' }, ' Addresses can be spoofed or relayed.')] : null,
        about: [
          ['What a source is', 'The address a decoy saw, or the key a rule linked events by. It is not a verified identity: NAT and proxies can combine several people in one, and one person can use several.'],
          ['Which are listed', `The ${limit} with the most events in the window. The number in the title counts all of them.`],
          ['When they came', 'Each strip is the window from left to right. A line is one visit, drawn as on the Field; a thin line runs from the first to the last event where the visits themselves are too old to be listed.'],
        ],
      }),
      sources.length ? [
        h('div', { class: 'field__bar' }, h('p', { class: 'field__note' }, note), h('div', { class: 'field__tools' }, trackKey())),
        h('div', { class: ['area', 'area--table'] },
          table({
            caption: 'Sources',
            columns: [
              { label: 'Source', className: 'nowrap', lead: true, sort: (s) => s.source, cell: (s) => h('a', { href: href('sources', s.source), 'data-row-link': '' }, evidence(s.source, { max: 40 })) },
              { label: `Visits in ${WHEN[window]}`, className: 'col-strip', cell: (s) => { const slot = h('span', { class: 'strip-slot' }, strip(s)); slots.set(s.source, slot); return slot; } },
              { label: 'Events', num: true, sort: (s) => s.events, cell: (s) => formatCount(s.events) },
              { label: 'Canary touches', num: true, sort: (s) => s.canary_invocations, cell: (s) => (s.canary_invocations ? formatCount(s.canary_invocations) : h('span', { class: 'muted' }, '0')) },
              { label: 'Severity', sort: (s) => severityRank(s.max_severity), sortFirst: 'desc', cell: (s) => sevChip(s.max_severity) },
              { label: 'Surfaces', className: 'nowrap', cell: (s) => realKinds(s.kinds).map(surfaceName).join(', ') || '—' },
              { label: 'Last seen', className: 'nowrap', sort: (s) => timeValue(s.last_seen), sortFirst: 'desc', cell: (s) => timeEl(s.last_seen, { relative: true }) },
            ],
            rows: sources,
            // The server ranks by event count; the header says so.
            sort: { key: 'Events', dir: 'desc' },
          }),
          cut ? h('div', { class: ['vrows__foot', 'pager'] }, h('span', { class: 'muted' }, Number.isInteger(total) ? `Top ${formatCount(sources.length)} of ${formatCount(total)}` : `Top ${formatCount(sources.length)}`),
            limit === '50' ? h('button', { class: 'btn', type: 'button', on: { click: () => go({ limit: '200' }) } }, 'Show top 200') : null) : null)]
        : h('div', { class: 'area' }, empty('Nobody came by', '', window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('sources', { window: '7d' }) }, 'Show 7 days') : null, { art: true })));
    root.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.target.closest?.('a, button') || String(getSelection?.() ?? '')) return;
      e.target.closest?.('tr')?.querySelector('[data-row-link]')?.click();
    });
    if (sources.length && ctx.api.sessions) readVisits();
  },
};
