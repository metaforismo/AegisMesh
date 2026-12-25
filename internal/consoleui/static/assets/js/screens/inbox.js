// Inbox: get through what needs attention, fast. The list keeps its place
// while the thing a notice is about opens beside it: the event, the visit,
// the campaign, the case. j and k move and preview, x marks as read and goes
// to the next, o opens the page. It shares the bell's store, so marking here
// updates the badge and the panel.
//
// Kind and unread are asked of the server (it pages the inbox newest
// first); the minimum severity applies to what is loaded, and the page says
// so. Filtered views use their own list and pass the server's unread count
// back to the bell.

import { h, mount } from '../lib/dom.js';
import { describeError } from '../lib/api.js';
import { href, parseHash, withQuery } from '../lib/route.js';
import { SEVERITIES } from '../lib/taxonomy.js';
import { formatCount, formatRelative, formatMoment } from '../lib/format.js';
import { createInbox, normalizeInboxFilters, matchesInbox, isNotificationId, NOTIFICATION_KINDS, KIND_META } from '../lib/notify.js';
import { normalizeCampaign, spanText, plural } from '../lib/insight.js';
import { readingsText } from '../lib/playbook.js';
import { pageHead, empty, evidence, sourceName, toast, pager, segmented, sevChip, badge, labelFor, LIST_CAP } from '../ui/components.js';
import { createListPane } from '../ui/listpane.js';
import { notificationGroups, kindMark } from '../ui/notify-list.js';
import { playbookGlyph } from '../ui/playbook.js';
import { caseBrief } from '../ui/casebrief.js';
import { renderEventDetail } from './event.js';
import { visitPane } from './sessions.js';

const PAGE = 100;
const TARGET_WORDS = { events: 'the events', campaigns: 'the campaigns', event: 'the event', attack_session: 'the visit', campaign: 'the campaign', investigation: 'the case', posture: 'Posture', settings: 'Settings' };

// "28 unread notices", or what there is instead.
export function inboxTitle(unread, listed) {
  if (Number.isInteger(unread) && unread > 0) return `${plural(unread, 'unread notice')}`;
  return listed ? 'Nothing unread' : 'No notices yet';
}

// Who is behind a notice that counts many: the most frequent first.
function foldedFrom(e) {
  const more = e.sourceCount - e.sources.length;
  return [e.sources.length ? h('ul', { class: 'plain-list' }, e.sources.map((s) => h('li', null, h('a', { href: href('sources', s.source) }, sourceName(s.source, { max: 40 })), h('span', { class: 'note' }, ` ${plural(s.events, 'event')}`))),
    more > 0 ? h('li', { class: 'note' }, `and ${plural(more, 'other address', 'other addresses')}`) : null) : null,
  e.note ? h('p', { class: 'note' }, e.note) : null];
}

function campaignBrief(d) {
  const c = normalizeCampaign(d);
  const span = spanText(c.firstSeen, c.lastSeen);
  return h('div', { class: 'pane__in' },
    h('div', { class: 'pane__head' },
      h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, `${plural(c.sourceCount, 'source')} took the same steps`), sevChip(c.maxSeverity)),
      h('p', { class: 'pane__facts' }, `${plural(c.sessionCount, 'visit')}${span ? `, ${span}` : ''}. Last seen ${formatRelative(c.lastSeen)}.`)),
    c.label ? h('p', null, evidence(c.label, { max: 160 })) : null,
    c.steps.length ? playbookGlyph(c, { width: 480 }) : null,
    readingsText(d?.automation_counts) ? h('p', null, readingsText(d.automation_counts), '.') : null,
    h('p', { class: 'note' }, 'Similar steps, not proof of one operator.'));
}

export default {
  title: 'Inbox',
  async render(root, ctx) {
    const f = normalizeInboxFilters(ctx.route.query);
    const serverQuery = { kind: f.kind || undefined, unread: f.unread ? '1' : undefined };
    const narrowed = Boolean(f.kind || f.unread);
    // The unfiltered view shares the bell's store; a narrowed one keeps its
    // own list, and its unread count (always the whole inbox's) goes to the bell.
    const inbox = !narrowed && ctx.inbox ? ctx.inbox : createInbox({ api: ctx.api });
    const forwardUnread = narrowed && ctx.inbox ? inbox.subscribe((st) => ctx.inbox.setUnread(st.unread)) : () => {};
    inbox.load(await ctx.api.notifications({ limit: PAGE, ...serverQuery }, { signal: ctx.signal }));

    const go = (patch) => ctx.navigate(withQuery(ctx.route, { open: '', ...patch }));
    const status = h('p', { class: 'visually-hidden', role: 'status' });
    const titleText = h('span');
    const lead = h('span');
    const listSlot = h('div', { class: 'inbox-list' });
    const pagerSlot = h('div', { class: 'vrows__foot' });
    const pane = h('section', { class: 'pane', 'aria-labelledby': 'pane-title' });
    const bodySlot = h('div');
    const markAll = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'Mark all as read');
    const failed = (err) => toast('error', `Could not mark as read: ${describeError(err).detail} It is still unread.`);
    const find = (id) => inbox.state().items.find((x) => x.id === id);
    const markRead = (it) => (it.read ? Promise.resolve() : inbox.markRead([it.id]).then(() => { status.textContent = `Marked as read: ${it.title}`; }, failed));
    markAll.addEventListener('click', () => {
      markAll.disabled = true;
      inbox.markAll().then(() => { status.textContent = 'Everything is marked as read.'; }, failed).finally(() => { markAll.disabled = false; });
    });

    // ---- The pane: the notice, then what it is about ----
    const about = async (it, signal) => {
      const to = it.href ? parseHash(it.href) : null;
      try {
        if (to?.name === 'event') {
          const box = h('div');
          await renderEventDetail(box, ctx, to.params.id, { node: to.query.node, inDrawer: true, signal, attached: () => split.reload() });
          return [...box.childNodes];
        }
        if (to?.name === 'attack_session') return visitPane(await ctx.api.attackSession(to.params.id, { signal }), ctx);
        if (to?.name === 'campaign') return campaignBrief(await ctx.api.campaign(to.params.id, { signal }));
        if (to?.name === 'investigation') return caseBrief(ctx, await ctx.api.investigation(to.params.id, { signal }), { signal });
      } catch (err) {
        if (err?.code !== 'not_found') throw err;
        return h('div', { class: 'pane__in' }, h('p', { class: 'quiet' }, `${(TARGET_WORDS[to?.name] || 'What it points at').replace(/^./, (x) => x.toUpperCase())} is no longer in the index. The notice stays.`));
      }
      return null;
    };
    const noticeHead = (it) => {
      const to = it.href ? parseHash(it.href).name : '';
      const read = h('button', { class: ['btn', 'btn--sm'], type: 'button', disabled: it.read }, it.read ? 'Read' : 'Mark as read');
      read.addEventListener('click', () => { read.disabled = true; read.textContent = 'Read'; markRead(it); });
      return h('div', { class: 'npane' },
        h('p', { class: 'npane__what' }, kindMark(it.kind), h('span', null, formatRelative(it.last_at || it.created_at)), it.group_count > 1 && !it.events ? h('span', null, `${formatCount(it.group_count)} times since ${formatMoment(it.created_at)}`) : null),
        h('p', { class: 'npane__title' }, it.title, it.passed ? [' ', badge('ok', 'Has passed')] : null),
        it.summary ? h('p', { class: 'npane__text' }, it.summary) : null,
        it.events ? foldedFrom(it.events) : null,
        h('div', { class: 'btn-row' }, it.href ? h('a', { class: ['btn', 'btn--sm', 'btn--primary'], href: it.href }, it.events ? `Open ${it.events.count === 1 ? 'the event' : `the ${formatCount(it.events.count)} events`}` : `Open ${TARGET_WORDS[to] || 'it'}`) : null, read,
          it.source ? h('a', { class: ['btn', 'btn--sm', 'btn--quiet'], href: href('sources', it.source) }, it.before ? 'Its earlier visits' : 'All from this source') : null));
    };

    const rowsNow = () => [...listSlot.querySelectorAll('.notify-item')];
    // x: done with this one. The next unread takes its place, so a whole
    // list goes by with one key.
    const doneAndNext = (id) => {
      const it = find(id);
      if (!it) return;
      const ids = rowsNow().map((li) => li.getAttribute('data-id'));
      const at = ids.indexOf(id);
      const next = [...ids.slice(at + 1), ...ids.slice(0, Math.max(0, at)).reverse()].find((x) => !find(x)?.read && x !== id);
      markRead(it);
      if (next) split.choose(next);
    };
    const split = createListPane(ctx, {
      rows: rowsNow, pane,
      read: (r) => (isNotificationId(r.query.open) ? r.query.open : ''), write: (id) => ({ open: id }),
      pageOf: (id) => find(id)?.href || null,
      async load(id, signal) {
        const it = find(id);
        if (!it) return empty('This notice is not in the loaded list', 'Load older ones to reach it.', null, { icon: 'bell' });
        const body = await about(it, signal);
        return [noticeHead(it), body];
      },
      // Following a row is reading it; passing over it with j and k is not.
      onShow: (id, { by }) => { const it = find(id); if (it && by === 'route') markRead(it); },
      onKey: (e, shown) => {
        if (e.key !== 'x') return false;
        const row = e.target?.closest?.('.notify-item')?.getAttribute('data-id') || shown;
        if (!row) return false;
        doneAndNext(row);
        return true;
      },
    });

    let had = null;
    function draw() {
      const { items, unread, next } = inbox.state();
      const shown = items.filter((it) => matchesInbox(it, f));
      const filtered = Boolean(f.kind || f.severity || f.unread);
      titleText.textContent = inboxTitle(unread, items.length > 0 || filtered);
      lead.textContent = f.severity ? `${formatCount(shown.length)} of ${formatCount(items.length)} loaded ${shown.length === 1 ? 'is' : 'are'} ${labelFor(f.severity).toLowerCase()} or above.` : '';
      markAll.hidden = !unread;
      const focused = globalThis.document.activeElement?.closest?.('.notify-item')?.getAttribute('data-id') || '';
      if (had !== Boolean(shown.length)) {
        had = Boolean(shown.length);
        mount(bodySlot, had
          ? h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, listSlot, pagerSlot), pane)
          : h('div', { class: 'area' }, filtered ? empty('Nothing here matches', '', h('a', { class: ['btn', 'btn--primary'], href: '#/inbox' }, 'Show everything'), { art: true }) : empty('Nothing has needed your attention', '', h('a', { class: 'btn', href: '#/settings/notifications' }, 'What you are told about'), { art: true })));
      }
      mount(listSlot, notificationGroups(shown, { headingLevel: 'h2', hrefOf: (it) => split.target(it.id), onRead: markRead }));
      split.mark();
      mount(pagerSlot, pager({
        shown: items.length, hasMore: Boolean(next), cap: LIST_CAP,
        capText: 'The inbox stops here.',
        onMore: async () => {
          inbox.load(await ctx.api.notifications({ limit: PAGE, cursor: next, ...serverQuery }, { signal: ctx.signal }), { append: true });
        },
      }));
      if (focused) rowsNow().find((li) => li.getAttribute('data-id') === focused)?.querySelector('[data-row-link]')?.focus({ preventScroll: true });
    }
    const unsubscribe = inbox.subscribe(() => draw());

    const select = (label, value, options, onChange) => h('select', { class: ['select', 'filterline__select'], 'aria-label': label, on: { change: (e) => onChange(e.target.value) } }, options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)));
    draw();
    mount(root,
      pageHead({
        title: titleText,
        lead,
        actions: [markAll],
        about: [
          ['What lands here', 'High and critical findings, planted credentials coming back, planted instructions followed, new campaigns, posture changes, cases assigned to you and changes to your account. Notices stay in the console; nothing is sent anywhere.'],
          ['Going through it', 'j and k move and preview without marking anything. Following a notice marks it read. x marks it read and goes to the next unread one. o opens its page.'],
          ['When many come at once', 'Past 20 a minute the inbox stops listing them one by one and counts them in one notice for each rule, with a link to exactly those events. The list is ordered by the latest thing a notice counts.'],
          ['Choosing what you are told', h('a', { href: '#/settings/notifications' }, 'Notification settings')],
        ],
      }),
      h('div', { class: 'filterline' },
        segmented({ label: 'Show', options: [['', 'All'], ['1', 'Unread']], value: f.unread ? '1' : '', onChange: (v) => go({ unread: v }) }),
        select('Kind', f.kind, [['', 'Every kind'], ...NOTIFICATION_KINDS.map((k) => [k, KIND_META[k].name])], (v) => go({ kind: v })),
        select('Minimum severity', f.severity, [['', 'Any severity'], ...SEVERITIES.map((s) => [s, `${labelFor(s)} or higher`])], (v) => go({ severity: v }))),
      status, bodySlot);

    return {
      cleanup() {
        unsubscribe();
        forwardUnread();
        split.cleanup();
      },
      update: split.sync,
      mounted: () => split.sync(ctx.route),
    };
  },
};
