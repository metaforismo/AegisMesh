// Events: the log. Every recorded event on one line, newest first, with the
// chosen one beside it. Filters are one row; live mode adds new lines at the
// top, and holds them back whenever that would move a line someone is
// reading or pointing at.

import { h, mount } from '../lib/dom.js';
import { href, normalizeEventFilters, matchesEventFilters, EVENT_FILTER_KEYS, isEventId } from '../lib/route.js';
import { CLASSIFICATIONS, SENSOR_KINDS, SEVERITIES, classificationMeta, severityLabel } from '../lib/taxonomy.js';
import { formatCount, formatMoment, localInputToRfc3339, rfc3339ToLocalInput } from '../lib/format.js';
import { RingBuffer, createLiveStream } from '../lib/stream.js';
import { createBatcher } from '../lib/batch.js';
import { pageHead, selectField, inputField, empty, banner, pager, filterChip, anchorPopover, openDialog, toast } from '../ui/components.js';
import { activeFilterChips, addFilterHref, describeFilter, FILTER_NAMES } from '../lib/filters.js';
import { loadViews, storeViews, addView, removeView, viewFilters } from '../lib/views.js';
import { icon } from '../ui/icons.js';
import { eventKey, parseEventKey, normalizeNodeFilter, nodeFilterOptions, originVisible, isNodeId } from '../lib/origin.js';
import { notFoundInTenant } from './shared.js';
import { tenantInfo } from '../lib/tenant.js';
import { plural } from '../lib/insight.js';
import { eventLog } from '../ui/eventlog.js';
import { eventKeyHref } from '../ui/event-drawer.js';
import { createListPane } from '../ui/listpane.js';
import { renderEventDetail } from './event.js';

const PAGE = 50;
const LIVE_CAP = 500;
// Rows kept on the page in live mode. Older rows are trimmed from the bottom
// so a long session never grows the page without bound.
const MAX_ROWS = 300;
const PER_FRAME = 40;

// The questions asked most, one press away.
const QUICK = [['severity', 'high', 'High and above'], ['classification', 'canary_invocation', 'Decoy tool calls'], ['classification', 'correlation_signal', 'Linked by a rule']];

// Everything about the filters on one line: search, the full set behind one
// button, what is active as chips, then saved views.
function filterLine(filters, sensors, onApply, { showOrigin = false, nodes = [], live = false, views, liveToggle } = {}) {
  const chips = activeFilterChips(filters, { live });
  const fields = h('div', { class: ['menu', 'filterpop'], id: 'event-filters', popover: 'auto', tabindex: '-1', role: 'group', 'aria-label': 'All filters' },
    h('div', { class: 'filterpop__grid' },
      selectField({ label: 'Severity', name: 'severity', value: filters.severity || '', options: [['', 'Any, or no finding'], ...SEVERITIES.map((s) => [s, `${severityLabel(s)} or higher`])] }),
      selectField({ label: 'Class', name: 'classification', value: filters.classification || '', options: [['', 'Any'], ...CLASSIFICATIONS.map((c) => [c, classificationMeta(c).label])] }),
      selectField({ label: 'Decoy', name: 'sensor', value: filters.sensor || '', options: [['', 'Any'], ...sensors.map((s) => [s.id, `${s.id}, ${String(s.kind).toUpperCase()}`]), ...(filters.sensor && !sensors.some((s) => s.id === filters.sensor) ? [[filters.sensor, filters.sensor]] : [])] }),
      selectField({ label: 'Protocol', name: 'kind', value: filters.kind || '', options: [['', 'Any'], ...SENSOR_KINDS.map((k) => [k, k.toUpperCase()])] }),
      inputField({ label: 'Source', name: 'source', value: filters.source || '', mono: true, placeholder: 'Exact', maxlength: 255 }),
      inputField({ label: 'Rule', name: 'rule', value: filters.rule || '', mono: true, placeholder: 'PI-001', maxlength: 64 }),
      inputField({ label: 'Since, UTC', name: 'since', type: 'datetime-local', value: rfc3339ToLocalInput(filters.since) }),
      inputField({ label: 'Until, UTC', name: 'until', type: 'datetime-local', value: rfc3339ToLocalInput(filters.until) }),
      showOrigin ? selectField({ label: 'Node', name: 'node', value: filters.node || '', options: nodeFilterOptions(nodes, filters.node) }) : null),
    h('div', { class: 'filterpop__foot' }, h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, 'Apply filters')));
  const more = h('button', { class: 'btn', type: 'button', popovertarget: 'event-filters' }, icon('filter', { size: 'sm' }), 'Filters');
  anchorPopover(fields, more);
  const quick = QUICK.filter(([k]) => !filters[k]).map(([k, v, label]) => h('a', { class: ['btn', 'btn--quiet', 'filterline__quick'], href: addFilterHref(filters, k, v, { live }) }, label));
  const form = h('form', { class: ['filterline', 'filterline--full'], 'aria-label': 'Filter events' },
    h('span', { class: 'input-icon' },
      icon('search', { size: 'sm' }),
      h('input', { class: 'input', id: 'f-q', name: 'q', type: 'search', maxlength: 128, placeholder: 'Search text, sources, rules', prop: { value: filters.q || '' }, autocomplete: 'off', spellcheck: 'false', enterkeyhint: 'search', 'data-search': '', 'aria-keyshortcuts': '/', 'aria-label': 'Search summaries, sources and rule ids' }),
      h('kbd', { class: 'input-icon__kbd', 'aria-hidden': 'true' }, '/')),
    more, fields,
    chips.length ? h('span', { class: 'fchip-row', role: 'group', 'aria-label': 'Active filters' }, chips.map(filterChip)) : null,
    quick,
    chips.length ? h('a', { class: ['btn', 'btn--quiet'], href: href('events', { live: live ? '1' : '' }) }, 'Clear all') : null,
    h('span', { class: 'filterline__end' }, views, liveToggle));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const el = form.elements;
    onApply({
      node: el.node ? el.node.value : (filters.node || ''),
      classification: el.classification.value, severity: el.severity.value, sensor: el.sensor.value, kind: el.kind.value,
      source: el.source.value.trim(), rule: el.rule.value.trim(), q: el.q.value,
      since: localInputToRfc3339(el.since.value), until: localInputToRfc3339(el.until.value),
    });
  });
  return form;
}

// Saved views: a menu of filter sets kept in this browser, per tenant.
// Only non-evidence filters are stored (lib/views.js says why).
function viewsControl(ctx, filters, { live }) {
  const tenant = tenantInfo(ctx.session).active || 'default';
  const store = (() => {
    try {
      return globalThis.localStorage || null;
    } catch {
      return null;
    }
  })();
  let views = loadViews(store, tenant);
  const button = h('button', { class: ['btn', 'btn--quiet'], type: 'button', popovertarget: 'views-menu' }, icon('bookmark', { size: 'sm' }), 'Views');
  const list = h('ul', { class: 'menu__list' });
  const saveBtn = h('button', { class: ['btn', 'btn--sm', 'btn--block', 'menu__action'], type: 'button' }, icon('plus', { size: 'sm' }), 'Save current filters…');
  const menu = h('div', { class: ['menu', 'views-menu'], id: 'views-menu', popover: 'auto', tabindex: '-1', 'aria-labelledby': 'views-menu-title' },
    h('p', { class: 'menu__title', id: 'views-menu-title' }, 'Saved views'),
    list, saveBtn,
    h('p', { class: 'menu__note' }, 'Stored in this browser only, for this tenant. Source and search filters are never saved: they are attacker-supplied evidence.'));
  const summary = (f) => Object.entries(f).map(([k, v]) => `${FILTER_NAMES[k] || k} ${describeFilter(k, v).text}`).join(', ');
  const paint = () => {
    const savable = viewFilters(filters);
    saveBtn.disabled = !store || !Object.keys(savable.filters).length;
    saveBtn.title = !store ? 'This browser does not allow local storage' : (saveBtn.disabled ? 'Set a filter other than source or search first' : '');
    mount(list, views.length ? views.map((v) => {
      const remove = h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'btn--sm'], type: 'button', 'aria-label': `Delete view ${v.name}`, title: 'Delete view' }, icon('close', { size: 'sm' }));
      remove.addEventListener('click', () => {
        views = removeView(views, v.name);
        storeViews(store, tenant, views);
        paint();
        toast('ok', `Deleted view “${v.name}”.`);
      });
      return h('li', { class: 'views-menu__row' },
        h('a', { class: 'menu__item', href: href('events', { ...v.filters, live: live ? '1' : '' }) },
          h('span', { class: 'stack-tight' }, h('span', { class: 'menu__label' }, v.name), h('span', { class: 'views-menu__summary' }, summary(v.filters)))),
        remove);
    }) : h('li', { class: 'views-menu__empty' }, 'No saved views yet. Set some filters, then save them here.'));
  };
  saveBtn.addEventListener('click', async () => {
    menu.hidePopover?.();
    const { dropped } = viewFilters(filters);
    const name = await openDialog({
      title: 'Save these filters as a view',
      submitLabel: 'Save view',
      build: () => [
        inputField({ label: 'Name', name: 'viewname', maxlength: 48, required: true, hint: 'Shown only in this browser.' }),
        h('p', { class: 'muted' }, summary(viewFilters(filters).filters)),
        dropped.length ? h('p', { class: 'muted' }, `Not saved: ${dropped.map((k) => FILTER_NAMES[k].toLowerCase()).join(' and ')} (evidence never goes into browser storage).`) : null,
      ],
      onSubmit: async (form) => {
        const next = addView(views, form.elements.viewname.value, filters);
        if (!storeViews(store, tenant, next.views)) throw new Error('This browser refused to store the view (private mode or storage full).');
        views = next.views;
        return form.elements.viewname.value;
      },
    });
    if (name) {
      paint();
      toast('ok', 'View saved in this browser.');
    }
  });
  menu.addEventListener('click', (e) => { if (e.target.closest?.('a')) menu.hidePopover?.(); });
  anchorPopover(menu, button, { align: 'right' });
  paint();
  return [button, menu];
}

const FILTER_LABELS = { ...Object.fromEntries(EVENT_FILTER_KEYS.map((k) => [k, FILTER_NAMES[k].toLowerCase()])) };

const STATE_TEXT = {
  connecting: 'Connecting…',
  live: 'Following. New events arrive at the top.',
  checking: 'Interrupted. Checking your session…',
  reconnecting: 'Interrupted. Reconnecting',
  crowded: 'No live updates here.',
  expired: 'Your session ended, so live updates stopped.',
  stopped: 'Not following.',
};

// Refused because as many are open as may be: whose, and what helps.
export const crowdedWords = ({ mine, limit, delay }) => ` ${mine
  ? `You already have ${limit ? `${limit} pages` : 'as many pages'} open that follow events${limit ? ', the most one person can have' : ' as one person can have'}. Close one of them.`
  : 'As many pages follow events as this console can serve.'} It tries again in ${Math.round(delay / 60e3)} min; until then, reload to see what is new.`;

export default {
  title: 'Events',
  async render(root, ctx) {
    const { filters, rejected } = normalizeEventFilters(ctx.route.query);
    const live = ctx.route.query.live === '1';
    // Fleet status decides whether rows carry an origin; the node list (hub
    // only) fills the Node filter. Neither failing blocks the list.
    const fleetP = ctx.api.fleet ? ctx.api.fleet({ signal: ctx.signal }).catch(() => null) : Promise.resolve(null);
    const nodesP = fleetP.then((f) => (f?.hub?.enabled && f.hub.accept_evidence === true && ctx.api.fleetNodes
      ? ctx.api.fleetNodes('', { signal: ctx.signal }).catch(() => null)
      : null));
    const [page, sensorsRes, node, fleet, nodesRes] = await Promise.all([
      ctx.api.events(filters, '', PAGE, { signal: ctx.signal }),
      ctx.api.sensors({ signal: ctx.signal }).catch(() => ({ sensors: [] })),
      ctx.api.node({ signal: ctx.signal }).catch(() => null),
      fleetP, nodesP,
    ]);

    let route = ctx.route;
    const firstRows = Array.isArray(page.events) ? page.events : [];
    let cursor = page.next_cursor || '';
    let total = Number(page.total_matched) || firstRows.length;
    let trimmed = 0;
    const accepting = fleet?.hub?.accept_evidence === true;
    const showOrigin = originVisible({ fleet, events: firstRows, filter: filters.node });
    const fleetNodes = Array.isArray(nodesRes?.nodes) ? nodesRes.nodes : [];
    const seen = new Set(firstRows.map(eventKey));
    const cleanups = [];
    const active = activeFilterChips(filters, { live });

    // ---- The answer ----
    const titleText = h('span');
    const seededNote = h('span', { class: 'page-head__qual', hidden: true }, ' Every event listed is seeded demo data.');
    const paintTitle = () => {
      titleText.textContent = total
        ? active.length ? `${plural(total, 'event')} ${total === 1 ? 'matches' : 'match'}` : `${plural(total, 'event')} to read`
        : active.length ? 'No events match these filters' : 'No events yet';
    };
    paintTitle();

    // ---- The log and its pane ----
    const read = (r) => {
      const id = r.query.event;
      const origin = normalizeNodeFilter(r.query.event_node);
      return isEventId(id) ? (isNodeId(origin) ? eventKey({ id, node: { id: origin } }) : id) : '';
    };
    const write = (key) => {
      const { id, node: from } = parseEventKey(key);
      return { event: id, event_node: from };
    };
    let split = null;
    const log = eventLog(firstRows, {
      hrefOf: (ev) => (split ? split.target(eventKey(ev)) : eventKeyHref(eventKey(ev))),
      origin: showOrigin,
      filterHref: (key, value) => (filters[key] === value ? null : addFilterHref(filters, key, value, { live })),
      onMix: (all) => { seededNote.hidden = !all; },
    });
    const pane = h('section', { class: ['pane', 'pane--wide'], 'aria-labelledby': 'pane-title' });
    split = createListPane(ctx, {
      rows: log.rows, pane, read, write, pageOf: eventKeyHref,
      async load(key, signal) {
        const next = h('div');
        const ref = parseEventKey(key);
        await renderEventDetail(next, ctx, ref.id, { node: ref.node, inDrawer: true, signal, attached: () => split.reload() });
        return [...next.childNodes];
      },
      gone: () => {
        const tenants = tenantInfo(ctx.session);
        return tenants.show ? notFoundInTenant(tenants) : empty('This event can no longer be read here', 'Older evidence stays on disk; aegismesh inspect reads it.');
      },
    });
    split.refresh();

    const pagerSlot = h('div', { class: 'vrows__foot' });
    const paintPager = () => {
      mount(pagerSlot, trimmed
        ? h('div', { class: 'pager' }, h('span', { class: 'muted' }, `Newest ${formatCount(log.size)} shown. Reload for older ones.`))
        : pager({
          shown: log.size, total, hasMore: Boolean(cursor),
          capText: 'The list stops here. Filter to see older events.',
          onMore: async () => {
            const next = await ctx.api.events(filters, cursor, PAGE, { signal: ctx.signal });
            const fresh = (next.events || []).filter((ev) => !seen.has(eventKey(ev)));
            for (const ev of fresh) seen.add(eventKey(ev));
            log.append(fresh);
            cursor = next.next_cursor || '';
            paintPager();
          },
        }));
    };

    // ---- Following ---------------------------------------------------------
    const held = new RingBuffer(LIVE_CAP);
    let paused = false;
    let hovering = false;
    const status = h('span', { class: 'livebar__text', role: 'status' });
    const showBtn = h('button', { class: ['btn', 'btn--sm', 'btn--primary'], type: 'button', hidden: true });
    const pauseBtn = h('button', { class: ['btn', 'btn--sm'], type: 'button', 'aria-pressed': 'false' }, 'Pause');
    const liveBar = live ? h('div', { class: 'livebar' }, h('span', { class: 'livebar__dot', 'aria-hidden': 'true' }), status, showBtn, pauseBtn) : null;
    const listBox = h('div', { class: 'listdetail__list' });
    const bodySlot = h('div');
    const paintBody = () => {
      if (!log.size && !live) {
        mount(bodySlot, h('div', { class: 'area' }, active.length
          ? empty('Nothing matches all of them', '', h('a', { class: ['btn', 'btn--primary'], href: href('events') }, 'Clear all'), { art: true })
          : empty('Decoys have no legitimate users', 'An empty log is normal. Events appear here as decoys record them.', h('div', { class: 'btn-row' }, h('a', { class: ['btn', 'btn--primary'], href: href('events', { live: '1' }) }, 'Go live'), h('a', { class: 'btn', href: '#/guide?t=index' }, 'What the console can see')), { art: true })));
        return;
      }
      mount(listBox, liveBar, log.size ? log.el : h('p', { class: 'log__wait' }, 'Waiting for the first event.'), log.size ? pagerSlot : null);
      mount(bodySlot, h('div', { class: ['listdetail', 'listdetail--log'] }, listBox, pane));
    };
    paintPager();
    paintBody();

    const barTop = () => (document.querySelector('.shell__top')?.offsetHeight || 0);
    const scrolledAway = () => listBox.getBoundingClientRect().top < barTop() - 4;
    const keyboardInside = () => log.el.contains(document.activeElement) && Boolean(document.activeElement?.matches?.(':focus-visible'));
    // Anything that would move a line under the reader's eyes, pointer or
    // keyboard waits.
    const holding = () => paused || hovering || document.hidden || scrolledAway() || keyboardInside();
    const setDocTitle = () => { document.title = `${held.size ? `(${formatCount(held.size)}) ` : ''}Events · AegisMesh`; };
    let streamState = 'stopped';
    let streamExtra = '';
    const paintBar = () => {
      if (!live) return;
      liveBar.setAttribute('data-state', paused && streamState === 'live' ? 'paused' : streamState);
      status.textContent = streamState === 'live' && paused ? 'Paused. New events wait here.' : `${STATE_TEXT[streamState] || streamState}${streamExtra}`;
      showBtn.hidden = held.size === 0;
      showBtn.textContent = `Show ${formatCount(held.size)} new${held.dropped ? `, ${formatCount(held.dropped)} older not kept` : ''}`;
      setDocTitle();
    };
    const insert = (events) => {
      const first = log.size === 0;
      log.prepend(events);
      const dropped = log.trim(MAX_ROWS);
      if (dropped) { trimmed += dropped; cursor = ''; }
      split.mark();
      paintPager();
      if (first) { paintBody(); split.sync(route); }
    };
    const release = () => {
      if (!held.size) return;
      const events = held.newestFirst();
      held.clear();
      insert(events);
      paintBar();
    };
    const settle = () => { if (live && !holding()) release(); };
    showBtn.addEventListener('click', () => {
      release();
      if (scrolledAway()) window.scrollTo({ top: 0, behavior: 'auto' });
    });
    pauseBtn.addEventListener('click', () => {
      paused = !paused;
      pauseBtn.textContent = paused ? 'Resume' : 'Pause';
      pauseBtn.setAttribute('aria-pressed', String(paused));
      settle();
      paintBar();
    });

    if (live) {
      log.el.addEventListener('pointerenter', (e) => { if (e.pointerType !== 'touch') hovering = true; });
      log.el.addEventListener('pointerleave', () => { hovering = false; settle(); });
      log.el.addEventListener('focusout', () => setTimeout(settle, 0));
      window.addEventListener('scroll', settle, { passive: true });
      document.addEventListener('visibilitychange', settle);
      cleanups.push(() => {
        window.removeEventListener('scroll', settle);
        document.removeEventListener('visibilitychange', settle);
      });
      const batcher = createBatcher({
        perFrame: PER_FRAME,
        flush: (items) => {
          const fresh = items.filter((ev) => matchesEventFilters(ev, filters) && !seen.has(eventKey(ev)));
          if (!fresh.length) return;
          for (const ev of fresh) seen.add(eventKey(ev));
          total += fresh.length;
          paintTitle();
          if (held.size || holding()) {
            for (const ev of fresh) held.push(ev);
            paintBar();
            settle();
          } else insert(fresh.reverse());
        },
      });
      const streamUrl = `/api/v1/events/stream${filters.node ? `?node=${encodeURIComponent(filters.node)}` : ''}`;
      const stream = createLiveStream({
        // The server narrows the stream by origin; every other filter is
        // re-applied in the browser.
        url: streamUrl,
        checkSession: async () => Boolean(await ctx.api.session()),
        probe: ctx.api.whyNoStream ? () => ctx.api.whyNoStream(streamUrl) : null,
        onEvent: (ev) => batcher.push(ev),
        onState: (state, d) => {
          streamState = state;
          streamExtra = state === 'reconnecting' && d.delay ? ` in ${Math.ceil(d.delay / 1000)} s.` : state === 'crowded' ? crowdedWords(d) : '';
          paintBar();
          if (state === 'expired') ctx.rerender();
        },
      });
      paintBar();
      stream.start();
      cleanups.push(() => stream.stop(), () => batcher.stop());
    }

    // The whole line is the target, not only its text. Clicks on other
    // controls and drags that selected text keep their own meaning.
    log.el.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.target.closest?.('a, button') || String(getSelection?.() ?? '')) return;
      e.target.closest?.('.lrow')?.querySelector('[data-row-link]')?.click();
    });

    const apply = (next) => {
      const { filters: clean } = normalizeEventFilters(next);
      ctx.navigate(href('events', { ...clean, live: live ? '1' : '' }));
    };
    const liveToggle = h('a', { class: 'btn', href: href('events', { ...filters, live: live ? '' : '1' }), 'aria-label': live ? 'Stop following live events' : 'Follow live events' }, icon(live ? 'pause' : 'live', { size: 'sm' }), live ? 'Stop live' : 'Go live');
    const history = node?.index?.history;
    const encrypted = node?.storage?.encrypted === true;
    const quals = [
      // Why this is more than the events the Field counts.
      active.length || !log.size ? '' : 'Lines with a triangle are signals the rules wrote, not something a visitor sent.',
      history === 'truncated' ? (node?.index?.oldest ? `They start ${formatMoment(node.index.oldest)}; older ones are on disk.` : 'Only the newest events can be read here.') : '',
      history === 'unavailable' && !(accepting && !encrypted) ? 'Since process start only.' : '',
      accepting ? 'Includes forwarded copies.' : '',
    ].filter(Boolean).join(' ');

    mount(root,
      pageHead({
        title: titleText,
        lead: log.size || live ? ['Newest first. Yellow labels are words a visitor sent.', quals ? h('span', { class: 'page-head__qual' }, ` ${quals}`) : null, seededNote] : quals || null,
        about: [
          ['What an event is', ['One thing a decoy recorded: an observation, not an incident. ', h('a', { href: '#/guide?t=classification' }, 'The three kinds')]],
          ['What the log holds', ['The console’s copy in memory, newest events first. Older evidence stays on disk: ', h('code', null, 'aegismesh inspect'), ' reads it.']],
          history === 'unavailable' && encrypted ? ['Evidence is encrypted at rest', 'The runtime holds no key to read it back, so events stored before this start cannot be shown.'] : null,
          ['Following live', 'New events wait while the pointer or the keyboard is on the log, while you are scrolled down, and while the tab is hidden, so a line never moves while you read it. Filters are applied again in the browser.'],
          accepting ? ['Forwarded evidence', 'This hub also lists events its enrolled nodes forwarded. Forwarding is experimental and best effort: losses are counted per node on the Fleet page, history starts at the hub’s last restart, and each node’s own store remains the authoritative record.'] : null,
        ],
      }),
      rejected.length ? banner('warn', 'Part of this link was ignored', `Not a valid filter: ${[...new Set(rejected)].map((k) => FILTER_LABELS[k]).join(', ')}.`) : null,
      filterLine(filters, sensorsRes.sensors || [], apply, { showOrigin, nodes: fleetNodes, live, views: viewsControl(ctx, filters, { live }), liveToggle }),
      bodySlot);

    return {
      cleanup() {
        split.cleanup();
        for (const fn of cleanups.splice(0)) fn();
        document.title = 'Events · AegisMesh';
      },
      update: (r) => { route = r; split.sync(r); },
      mounted: () => split.sync(route),
    };
  },
};
