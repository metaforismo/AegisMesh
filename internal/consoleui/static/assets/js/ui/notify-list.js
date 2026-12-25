// Notices as rows, shared by the bell's panel and the Inbox. Every string
// from the server is a Text node; a row links only to a route lib/notify.js
// validated.

import { h } from '../lib/dom.js';
import { KIND_META, groupByDay } from '../lib/notify.js';
import { formatCount, formatMoment } from '../lib/format.js';
import { badge, sevChip, timeEl } from './components.js';
import { icon } from './icons.js';

// The kind's glyph beside its word: a shape, never colour alone.
export function kindMark(kind, { word = true } = {}) {
  const meta = KIND_META[kind];
  if (!meta) return null;
  return h('span', { class: ['nkind', `nkind--${kind}`], title: meta.name },
    icon(meta.icon, { size: 'sm' }),
    word ? h('span', { class: 'nkind__word' }, meta.label) : h('span', { class: 'visually-hidden' }, meta.label));
}

// One notice. `hrefOf(it)` where the row leads (its own link by default);
// `onOpen(it)` runs when it is followed; `onRead(it)` marks it read without
// leaving. The whole row is the target.
export function notificationRow(it, { onOpen, onRead, now, hrefOf = (x) => x.href } = {}) {
  const unread = !it.read;
  const to = hrefOf(it);
  const words = [unread ? h('span', { class: 'visually-hidden' }, 'Unread: ') : null, it.title];
  const title = to
    ? h('a', { class: 'notify-item__title', href: to, 'data-notify-link': '', 'data-row-link': '' }, words)
    : h('span', { class: 'notify-item__title' }, words);
  if (to && onOpen) title.addEventListener('click', () => onOpen(it));
  let mark = null;
  if (unread && onRead) {
    mark = h('button', { class: ['btn', 'btn--ghost', 'btn--sm', 'btn--icon', 'notify-item__read'], type: 'button', 'aria-label': `Mark as read: ${it.title}`, title: 'Mark as read' }, icon('check', { size: 'sm' }));
    mark.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation?.();
      onRead(it);
    });
  }
  return h('li', { class: ['notify-item', unread ? 'is-unread' : ''], 'data-notify-id': it.id, 'data-id': it.id },
    h('span', { class: 'notify-item__mark' }, kindMark(it.kind, { word: false })),
    h('div', { class: 'notify-item__body' },
      title,
      it.summary ? h('p', { class: 'notify-item__summary' }, it.summary) : null,
      h('p', { class: 'notify-item__meta' },
        it.passed ? badge('ok', 'Has passed') : sevChip(it.severity),
        it.last_at || it.created_at ? timeEl(it.last_at || it.created_at, { relative: true, now }) : null,
        it.group_count > 1 && !it.events ? h('span', { class: 'notify-item__count', title: 'Repeats are counted here rather than listed again' }, `${formatCount(it.group_count)} times${it.last_at && it.last_at !== it.created_at ? ` since ${formatMoment(it.created_at, now)}` : ''}`) : null)),
    mark);
}

// Day-grouped list: a heading per day (in the chosen time zone), newest
// first. `headingLevel` follows where the list sits on the page.
export function notificationGroups(items, { headingLevel = 'h3', now = Date.now(), ...row } = {}) {
  return groupByDay(items, now).map((g) => h('section', { class: 'notify-day', 'aria-label': g.label },
    h(headingLevel, { class: 'notify-day__label' }, g.label),
    h('ul', { class: 'notify-list' }, g.items.map((it) => notificationRow(it, { ...row, now })))));
}
