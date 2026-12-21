// Sessions as a list with the chosen visit beside it. On wide screens a row
// opens in the pane and the URL keeps it (`open=<id>`); on narrower ones a
// row goes to the story. Every row starts with the visit's own shape.

import { h, mount } from '../lib/dom.js';
import { href, normalizeSessionFilters, isSessionId, withQuery } from '../lib/route.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import { boundsNote, formatDurationMs } from '../lib/story.js';
import { moveIndex, isTypingTarget } from '../lib/keys.js';
import { pageHead, segmented, sevChip, evidence, empty, pager, filterChip, errorState } from '../ui/components.js';
import { trackGlyph, sessionTrackView, carryGlyph } from '../ui/track.js';
import { keyStepList, readingLine, stageLabel } from '../ui/visit.js';
import { ruleChips } from './shared.js';
import { icon } from '../ui/icons.js';
import { isCampaignId, plural } from '../lib/insight.js';
import { visitBrief, visitFacts, readingOf } from '../lib/visit.js';
import { openInvestigationFrom } from '../ui/open-investigation.js';

const PAGE = 50;
const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WHEN = { '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days' };
const WIDE = '(min-width: 72rem)';

export const sessionHref = (s) => href('sessions', s.id);

function row(s, target) {
  const reading = readingOf(s);
  return h('li', { class: 'vrow', 'data-visit-row': '', 'data-id': s.id },
    h('a', { class: 'vrow__link', href: target(s), 'data-row-link': '' },
      trackGlyph(s),
      h('span', { class: 'vrow__main' },
        h('span', { class: 'vrow__src' }, evidence(s.source, { max: 34 })),
        h('span', { class: 'vrow__facts' }, visitBrief(s))),
      h('span', { class: 'vrow__side' },
        sevChip(s.max_severity),
        h('span', { class: 'vrow__when', title: formatDateTime(s.last_seen) }, formatRelative(s.last_seen))),
      reading.key === 'plain' ? null : h('span', { class: 'vrow__read' }, reading.phrase)));
}

// The pane: what the visit was, drawn, then its telling steps.
export function visitPane(d, ctx) {
  const track = sessionTrackView(d, { compact: true, stageLabel });
  const total = Number(d.event_count) || 0;
  let investigate = null;
  if (ctx.can('investigations.write')) {
    investigate = h('button', { class: 'btn', type: 'button' }, 'Open an investigation');
    investigate.addEventListener('click', () => openInvestigationFrom(ctx, {
      kind: 'session', id: d.id, source: String(d.source ?? ''), eventCount: total, maxSeverity: d.max_severity,
      fallbackIds: [...new Set((d.timeline || []).filter((e) => e.node_id === 'local').map((e) => e.event_id))].slice(0, 200),
    }));
  }
  const steps = keyStepList(d.timeline, { onHot: track.hot, source: d.source });
  return h('div', { class: 'pane__in' },
    h('div', { class: 'pane__head' },
      h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, evidence(d.source, { max: 60 })), sevChip(d.max_severity)),
      h('p', { class: 'pane__facts' }, `${visitFacts(d)}. Last seen ${formatRelative(d.last_seen)}.`)),
    track.el,
    d.timeline_truncated ? h('p', { class: 'note' }, `First ${formatCount((d.timeline || []).length)} of ${formatCount(total)} events drawn.`) : null,
    readingLine(d),
    h('div', { class: 'btn-row' },
      h('a', { class: ['btn', 'btn--primary'], href: sessionHref(d) }, 'Read the full story'),
      investigate,
      h('a', { class: ['btn', 'btn--quiet'], href: href('sources', d.source) }, 'All from this source'),
      isCampaignId(d.campaign_id) ? h('a', { class: ['btn', 'btn--quiet'], href: href('campaigns', d.campaign_id) }, 'Its campaign') : null),
    steps ? [h('h3', null, 'Telling steps'), steps] : null,
    h('dl', { class: 'facts' },
      [['First seen', formatDateTime(d.first_seen)], ['Typical gap', formatDurationMs(d.cadence?.median_gap_ms)], ['Rules', ruleChips(d.rule_ids, undefined, { max: 8 })]]
        .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))));
}

export default {
  title: 'Sessions',
  async render(root, ctx) {
    const f = normalizeSessionFilters(ctx.route.query);
    const res = await ctx.api.sessions(f.window, f.source || '', '', PAGE, { signal: ctx.signal });
    const rows = Array.isArray(res.sessions) ? [...res.sessions] : [];
    let route = ctx.route;
    let cursor = res.next_cursor || '';
    const total = Number(res.total_matched) || rows.length;
    const media = globalThis.matchMedia?.(WIDE);
    const wide = () => Boolean(media?.matches);
    const target = (s) => (wide() ? withQuery(route, { open: s.id }) : sessionHref(s));

    const list = h('ol', { class: 'vrows', 'aria-label': 'Sessions, most recently seen first' }, rows.map((s) => row(s, target)));
    const pagerSlot = h('div', { class: 'vrows__foot' });
    const pane = h('section', { class: 'pane', 'aria-labelledby': 'pane-title' });
    const paintPager = () => {
      mount(pagerSlot, pager({
        shown: rows.length, total, hasMore: Boolean(cursor),
        capText: 'The list stops here. Filter to see older sessions.',
        onMore: async () => {
          const next = await ctx.api.sessions(f.window, f.source || '', cursor, PAGE, { signal: ctx.signal });
          const more = next.sessions || [];
          rows.push(...more);
          list.append(...more.map((s) => row(s, target)));
          cursor = next.next_cursor || '';
          paintPager();
          paintLead();
        },
      }));
    };
    const lead = h('span');
    const paintLead = () => {
      const auto = rows.filter((s) => ['auto', 'agent'].includes(readingOf(s).key)).length;
      lead.textContent = rows.length ? `${formatCount(auto)} of ${rows.length === total ? 'them' : `the ${formatCount(rows.length)} listed`} ${auto === 1 ? 'reads' : 'read'} as automated or as a possible AI agent.${res.bounds?.scan_truncated ? ' Older events are past the scan limit.' : ''}` : '';
    };
    paintPager();
    paintLead();

    // ---- The pane ----
    let shown = '';
    let ctl = null;
    const mark = (id) => {
      for (const li of list.children) {
        const on = li.getAttribute('data-id') === id;
        li.classList.toggle('is-open', on);
        if (on) li.firstChild.setAttribute('aria-current', 'true');
        else li.firstChild.removeAttribute('aria-current');
      }
    };
    const open = async (id) => {
      if (!id || id === shown) return;
      shown = id;
      mark(id);
      ctl?.abort();
      ctl = new AbortController();
      const { signal } = ctl;
      pane.setAttribute('aria-busy', 'true');
      try {
        const d = await ctx.api.attackSession(id, { signal });
        if (signal.aborted || ctx.signal.aborted) return;
        mount(pane, visitPane(d, ctx));
        pane.scrollTop = 0;
      } catch (err) {
        if (signal.aborted || err?.name === 'AbortError') return;
        mount(pane, err?.code === 'not_found'
          ? empty('This session is no longer in the index', 'Sessions are rebuilt from the newest events, so one can age out or change its id.', null, { icon: 'story' })
          : errorState(err, () => { shown = ''; open(id); }));
      } finally {
        if (!signal.aborted) pane.removeAttribute('aria-busy');
      }
    };
    const sync = (r) => {
      route = r;
      const id = isSessionId(r.query.open) ? r.query.open : '';
      if (id && !wide()) { location.replace(sessionHref({ id })); return; }
      if (wide()) open(id || rows[0]?.id || '');
    };
    // Rows change where they lead when the window crosses the breakpoint.
    const onMedia = () => {
      for (const li of list.children) li.firstChild.setAttribute('href', target({ id: li.dataset.id }));
      if (wide()) open(shown || route.query.open || rows[0]?.id || '');
    };
    media?.addEventListener?.('change', onMedia);

    // j and k move through the list; Enter follows the row.
    const onKey = (e) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target) || document.querySelector('dialog[open]')) return;
      if (e.key !== 'j' && e.key !== 'k') return;
      const links = [...list.querySelectorAll('[data-row-link]')];
      const focused = links.indexOf(document.activeElement);
      const now = focused >= 0 ? focused : links.findIndex((a) => a.closest('li').dataset.id === shown);
      const j = moveIndex(now, e.key === 'j' ? 1 : -1, links.length);
      if (j < 0) return;
      e.preventDefault();
      links[j].focus({ preventScroll: true });
      links[j].scrollIntoView({ block: 'nearest' });
      if (wide()) location.replace(withQuery(route, { open: links[j].closest('li').dataset.id }));
    };
    document.addEventListener('keydown', onKey);

    const input = h('input', { class: ['input', 'input--mono'], id: 'f-source', name: 'source', type: 'search', maxlength: 255, placeholder: 'Source, exact', 'aria-label': 'Show one source only', autocomplete: 'off', spellcheck: 'false', 'data-search': '', prop: { value: '' } });
    const form = h('form', { class: 'filterline', 'aria-label': 'Filter sessions' },
      h('span', { class: 'input-icon' }, icon('search', { size: 'sm' }), input),
      h('button', { class: 'btn', type: 'submit' }, 'Filter'),
      f.source ? filterChip({ key: 'source', name: 'Source', text: f.source, evidence: true, removeHref: href('sessions', { window: f.window }) }) : null);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      ctx.navigate(href('sessions', { window: f.window, source: input.value.trim() }));
    });

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: f.window, onChange: (w) => ctx.navigate(href('sessions', { window: w, source: f.source || '' })) }));
    mount(root,
      pageHead({
        title: total ? `${plural(total, 'session')} ${WHEN[f.window]}` : `No sessions ${WHEN[f.window]}`,
        lead,
        about: [
          ['What a session is', 'Consecutive events from one source, split where it went quiet for more than 30 minutes. Counts cover the whole session, even the part before this window.'],
          ['What it is built from', boundsNote(res.bounds)],
          ['How a session reads', ['The reading comes from pace and from the rules that fired. It is an observation, never a verdict about who is behind it. ', h('a', { href: '#/guide?t=automation' }, 'More in the guide')]],
        ],
      }),
      form,
      rows.length
        ? h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, list, pagerSlot), pane)
        : h('div', { class: 'area' }, empty(f.source ? 'This source has no session here' : 'Nobody came by', '', f.window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('sessions', { window: '7d', source: f.source || '' }) }, 'Show 7 days') : null, { art: true })));
    carryGlyph(root);

    return {
      cleanup() {
        document.removeEventListener('keydown', onKey);
        media?.removeEventListener?.('change', onMedia);
        ctl?.abort();
      },
      update: sync,
      mounted: () => sync(route),
    };
  },
};
