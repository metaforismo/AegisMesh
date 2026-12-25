// Visits as a list with the chosen one beside it. On wide screens a row opens
// in the pane and the URL keeps it (`open=<id>`); on narrower ones a row goes
// to the story. Every row starts with the visit's own shape.
//
// The server filters (severity, reading, what the visitor did, one source),
// so a filter reaches every visit of the window and the title counts them
// all. An older server refuses these filters: the list then says so and shows
// what it can. The API calls a visit a session.

import { h, mount } from '../lib/dom.js';
import { href, normalizeSessionFilters, isSessionId, withQuery, SESSION_FILTER_KEYS, READINGS } from '../lib/route.js';
import { SEVERITIES, severityLabel } from '../lib/taxonomy.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import { boundsNote, formatDurationMs } from '../lib/story.js';
import { moveIndex, isTypingTarget } from '../lib/keys.js';
import { pageHead, segmented, sevChip, sourceName, empty, pager, filterChip, errorState, banner } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { trackGlyph, sessionTrackView, carryGlyph } from '../ui/track.js';
import { keyStepList, readingLine, stageLabel, changeWords } from '../ui/visit.js';
import { visitParts } from '../lib/track.js';
import { ruleChips } from './shared.js';
import { icon } from '../ui/icons.js';
import { isCampaignId, plural } from '../lib/insight.js';
import { visitBrief, visitFacts, readingOf, readGroups, groupClause } from '../lib/visit.js';
import { readCoverage, coveredWhen, coverageNote, sinceText, isPartial } from '../lib/coverage.js';
import { readMemory, visitSeen, sinceDay, memoryNotes } from '../lib/memory.js';
import { seenNote } from '../ui/memory.js';
import { caseMark, casesOf } from '../ui/case-mark.js';
import { visitCaseActions, visitCaseLine } from '../ui/open-investigation.js';

const PAGE = 50;
const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WHEN = { '1h': 'in the last hour', '24h': 'in the last 24 hours', '7d': 'in the last 7 days' };
const WIDE = '(min-width: 72rem)';

export const sessionHref = (s) => href('sessions', s.id);

function row(s, target, mem, res) {
  const reading = readingOf(s);
  return h('li', { class: 'vrow', 'data-visit-row': '', 'data-id': s.id },
    h('a', { class: 'vrow__link', href: target(s), 'data-row-link': '' },
      trackGlyph(s),
      h('span', { class: 'vrow__main' },
        h('span', { class: 'vrow__src' }, sourceName(s.source, { max: 34 })),
        h('span', { class: 'vrow__facts' }, visitBrief(s)),
        seenNote(visitSeen(s.visitor, mem)),
        caseMark(casesOf(res, s.source), { linked: false })),
      h('span', { class: 'vrow__side' },
        sevChip(s.max_severity),
        h('span', { class: 'vrow__when', title: formatDateTime(s.last_seen) }, formatRelative(s.last_seen))),
      reading.key === 'plain' ? null : h('span', { class: 'vrow__read' }, reading.phrase)));
}

// The pane: what the visit was, drawn, then its telling steps.
export function visitPane(d, ctx) {
  const track = sessionTrackView(d, { compact: true, stageLabel });
  const total = Number(d.event_count) || 0;
  const steps = keyStepList(d.timeline, { onHot: track.hot, source: d.source });
  return h('div', { class: 'pane__in' },
    h('div', { class: 'pane__head' },
      h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, sourceName(d.source, { max: 60 })), sevChip(d.max_severity)),
      h('p', { class: 'pane__facts' }, `${visitFacts(d)}. Last seen ${formatRelative(d.last_seen)}.`),
      seenNote(visitSeen(d.visitor, readMemory(d.visitor_memory)))),
    track.el,
    d.timeline_truncated ? h('p', { class: 'note' }, `First ${formatCount((d.timeline || []).length)} of ${formatCount(total)} events drawn.`) : null,
    d.actor?.mixed ? h('p', { class: 'reading' }, h('strong', null, 'A mixed visit. '), visitParts(d) ? changeWords(visitParts(d)) : null) : null,
    readingLine(d),
    visitCaseLine(d),
    h('div', { class: 'btn-row' },
      h('a', { class: ['btn', 'btn--primary'], href: sessionHref(d) }, 'Read the whole visit'),
      visitCaseActions(ctx, d, { primary: false }),
      h('a', { class: ['btn', 'btn--quiet'], href: href('sources', d.source) }, 'All from this source'),
      isCampaignId(d.campaign_id) ? h('a', { class: ['btn', 'btn--quiet'], href: href('campaigns', d.campaign_id) }, 'Its campaign') : null),
    steps ? [h('h3', null, 'Telling steps'), steps] : null,
    h('dl', { class: 'facts' },
      [['First seen', formatDateTime(d.first_seen)], ['Typical gap', formatDurationMs(d.cadence?.median_gap_ms)], ['Rules', ruleChips(d.rule_ids, undefined, { max: 8 })]]
        .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))));
}

const READING_WORDS = { possibly_ai_agent: 'Possible AI agent', likely_automated: 'Automated', likely_human: 'A person', inconclusive: 'No clear reading' };
const DID = { possibly_ai_agent: 'read as a possible AI agent', likely_automated: 'read as automated', likely_human: 'read as a person', inconclusive: 'have no clear reading' };

// "78 visits in the last 24 hours, where the visitor …": the server's count
// and what it was asked for.
export function visitsTitle(total, f, when) {
  if (!total) return SESSION_FILTER_KEYS.some((k) => f[k]) ? `No visit matches ${when}` : `No visits ${when}`;
  return `${plural(total, 'visit')} ${when}`;
}

export default {
  title: 'Visits',
  async render(root, ctx) {
    const f = normalizeSessionFilters(ctx.route.query);
    const base = { window: f.window, source: f.source };
    const wanted = SESSION_FILTER_KEYS.some((k) => f[k]);
    let query = { ...f };
    let refused = false;
    const groupsP = Promise.resolve(ctx.api.visitGroups?.(f.window, { signal: ctx.signal })).then(readGroups, () => null);
    let res;
    try {
      res = await ctx.api.sessions(query, '', PAGE, { signal: ctx.signal });
    } catch (err) {
      // An older server does not know these filters. Everything it has is
      // more use than an error, as long as the page says it is not filtered.
      if (!wanted || err?.status !== 400) throw err;
      query = base;
      refused = true;
      res = await ctx.api.sessions(query, '', PAGE, { signal: ctx.signal });
    }
    const groups = await groupsP;
    const cover = readCoverage(res.window_coverage);
    const canFilter = Boolean(res.window_coverage) && !refused;
    const mem = readMemory(res.visitor_memory);
    const rows = Array.isArray(res.sessions) ? [...res.sessions] : [];
    let route = ctx.route;
    let cursor = res.next_cursor || '';
    const total = Number(res.total_matched) || rows.length;
    const media = globalThis.matchMedia?.(WIDE);
    const wide = () => Boolean(media?.matches);
    const target = (s) => (wide() ? withQuery(route, { open: s.id }) : sessionHref(s));

    const list = h('ol', { class: 'vrows', 'aria-label': 'Visits, most recent first' }, rows.map((s) => row(s, target, mem, res)));
    const pagerSlot = h('div', { class: 'vrows__foot' });
    const pane = h('section', { class: 'pane', 'aria-labelledby': 'pane-title' });
    const paintPager = () => {
      mount(pagerSlot, pager({
        shown: rows.length, total, hasMore: Boolean(cursor),
        capText: 'The list stops here. Filter to see older visits.',
        onMore: async () => {
          const next = await ctx.api.sessions(query, cursor, PAGE, { signal: ctx.signal });
          const more = next.sessions || [];
          rows.push(...more);
          list.append(...more.map((s) => row(s, target, mem, next)));
          cursor = next.next_cursor || '';
          paintPager();
        },
      }));
    };
    paintPager();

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
          ? empty('This visit can no longer be read here', 'Visits are rebuilt from the newest events, so one can age out or change its id.', null, { icon: 'story' })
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

    const go = (patch) => ctx.navigate(href('sessions', { ...f, ...patch }));
    const chosen = f.group ? groups?.groups.find((g) => g.code === f.group) : null;
    const pick = (label, value, options, onChange) => h('select', { class: ['select', 'filterline__select'], 'aria-label': label, on: { change: (e) => onChange(e.target.value) } }, options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)));
    const input = h('input', { class: ['input', 'input--mono'], id: 'f-source', name: 'source', type: 'search', maxlength: 255, placeholder: 'Source, exact', 'aria-label': 'Show one source only', autocomplete: 'off', spellcheck: 'false', 'data-search': '', prop: { value: '' } });
    const groupOptions = [['', 'Whatever they did'], ...(groups?.groups || []).map((g) => [g.code, `${g.clause[0].toUpperCase()}${g.clause.slice(1)} (${formatCount(g.visits ?? g.visitors)})`])];
    if (f.group && !groupOptions.some(([v]) => v === f.group)) groupOptions.push([f.group, `${groupClause(f.group)[0].toUpperCase()}${groupClause(f.group).slice(1)} (0)`]);
    const form = h('form', { class: 'filterline', 'aria-label': 'Filter visits' },
      canFilter ? [
        groups ? pick('What the visitor did', f.group || '', groupOptions, (v) => go({ group: v })) : null,
        pick('Severity', f.severity || '', [['', 'Any severity'], ...[...SEVERITIES].reverse().map((v) => [v, v === 'critical' ? 'Critical' : `${severityLabel(v)} or higher`])], (v) => go({ severity: v })),
        pick('Reading', f.reading || '', [['', 'Any reading'], ...READINGS.map((v) => [v, READING_WORDS[v]])], (v) => go({ reading: v })),
        mem?.since || f.seen ? pick('Been here before', f.seen || '', [['', 'First visit or not'], ['first_time', `First visit since ${mem?.since ? sinceDay(mem.since) : 'the memory began'}`], ['before', 'Been here before']], (v) => go({ seen: v })) : null] : null,
      h('span', { class: 'input-icon' }, icon('search', { size: 'sm' }), input),
      h('button', { class: 'btn', type: 'submit' }, 'Find source'),
      f.source ? filterChip({ key: 'source', name: 'Source', text: f.source, evidence: true, removeHref: href('sessions', { ...f, source: '' }) }) : null,
      f.rule && canFilter ? filterChip({ key: 'rule', name: 'Rule', text: f.rule, mono: true, removeHref: href('sessions', { ...f, rule: '' }) }) : null,
      wanted && canFilter ? h('a', { class: ['btn', 'btn--quiet'], href: href('sessions', base) }, 'Clear filters') : null);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      go({ source: input.value.trim() });
    });

    const when = coveredWhen(cover, WHEN[f.window]);
    // Past what can be opened, the memory still counts them.
    const allSince = isPartial(cover) ? sinceText(groups?.period?.from) : '';
    const more = !allSince ? '' : chosen?.whole ? `${plural(chosen.whole.visitors, 'visitor')} in all ${allSince}.` : !wanted && !f.source && groups?.whole ? `${plural(groups.whole.visits, 'visit')} in all ${allSince}; only these can still be opened.` : '';
    // The export takes these filters, not whether they had been here before.
    const narrowed = canFilter ? Object.fromEntries(['severity', 'reading', 'rule', 'group'].filter((k) => f[k]).map((k) => [k, f[k]])) : {};
    const filters = Object.keys(narrowed).length ? narrowed : null;
    const regardless = f.seen && canFilter ? ', whether or not they had been here before' : '';
    const did = [chosen ? `${plural(chosen.visitors, 'visitor')} ${chosen.clause}` : f.group && canFilter ? groupClause(f.group) : '', f.reading && canFilter ? `visits that ${DID[f.reading]}` : '', f.seen && canFilter ? (f.seen === 'before' ? 'visitors who had been here before' : `first visits${mem?.since ? ` since ${sinceDay(mem.since)}` : ''}`) : '', f.severity && canFilter ? (f.severity === 'critical' ? 'critical severity' : `${severityLabel(f.severity).toLowerCase()} severity or higher`) : ''].filter(Boolean);
    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: f.window, onChange: (w) => go({ window: w }) }));
    mount(root,
      pageHead({
        title: visitsTitle(total, canFilter ? f : base, when),
        lead: [did.length ? `${did.join(', ').replace(/^./, (x) => x.toUpperCase())}. ` : null, more ? `${more} ` : null, h('span', { class: 'page-head__qual' }, [coverageNote(cover), !cover && res.bounds?.scan_truncated ? 'Older events are past the scan limit.' : '', 'Most recent first.'].filter(Boolean).join(' '))],
        actions: [downloadMenu(ctx, f.source
          ? { label: 'Get its files', scope: { source: f.source }, covers: `this source${wanted ? ', not only the visits filtered here' : ''}`, source: f.source }
          : filters ? { label: 'Get these addresses', scope: { window: f.window }, filters, found: `The visits filtered here${regardless}`, coversAll: `everyone who came ${WHEN[f.window]}, not only the visits filtered here` }
            : { label: 'Get the addresses', scope: { window: f.window }, covers: `everyone who came ${WHEN[f.window]}${regardless}` })],
        about: [
          ['What a visit is', 'What one source did, until it went quiet for more than 30 minutes. Counts cover the whole visit, even the part before this window, and leave out the signals AegisMesh wrote about it.'],
          ['What it is built from', boundsNote(res.bounds)],
          ...memoryNotes(mem),
          ['How a visit reads', ['The reading comes from pace and from the rules that fired. It is an observation, never a verdict about who is behind it. ', h('a', { href: '#/guide?t=automation' }, 'More in the guide')]],
        ],
      }),
      refused ? banner('info', 'This server cannot filter visits', 'It is older than the console, so every visit of the window is listed. Update the server to filter by severity, reading or what the visitor did.') : null,
      form,
      rows.length
        ? h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, list, pagerSlot), pane)
        : h('div', { class: 'area' }, wanted && canFilter
          ? empty('No visit matches all of this', '', h('a', { class: ['btn', 'btn--primary'], href: href('sessions', base) }, 'Clear filters'), { art: true })
          : empty(f.source ? 'This source made no visit here' : 'Nobody came by', '', f.window !== '7d' ? h('a', { class: ['btn', 'btn--primary'], href: href('sessions', { ...f, window: '7d' }) }, 'Show 7 days') : null, { art: true })));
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
