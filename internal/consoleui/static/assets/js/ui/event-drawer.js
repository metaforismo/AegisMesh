// The event side panel: one event over the page that listed it, with the
// next and previous one a key away. Used by the session story; the Events
// list shows the same detail in its own pane.

import { h } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { parseEventKey } from '../lib/origin.js';
import { icon } from './icons.js';

// An event's own page, from its key (the id plus, for forwarded evidence,
// its origin).
export const eventKeyHref = (key) => {
  const { id, node } = parseEventKey(key);
  return node ? href('events', id, { node }) : href('events', id);
};

export function createDrawer({ onRequestClose, onStep, onFull }) {
  const titleText = h('span', { class: 'drawer__title-text' }, 'Event');
  const position = h('span', { class: 'muted' });
  const prev = h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'btn--sm'], type: 'button', 'aria-label': 'Previous event (k)', title: 'Previous event (k)' }, icon('chevron-up'));
  const next = h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'btn--sm'], type: 'button', 'aria-label': 'Next event (j)', title: 'Next event (j)' }, icon('chevron-down'));
  const full = h('a', { class: ['btn', 'btn--sm'], href: '#/events' }, icon('external'), 'Full page');
  const close = h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'btn--sm'], type: 'button', 'aria-label': 'Close (Esc)', title: 'Close (Esc)' }, icon('close'));
  const body = h('div', { class: 'drawer__body' });
  const scroll = h('div', { class: 'drawer__scroll' }, body);
  const dialog = h('dialog', { class: 'drawer', 'aria-labelledby': 'drawer-title' },
    h('div', { class: 'drawer__frame' },
      h('div', { class: 'drawer__head' },
        h('p', { class: 'drawer__title', id: 'drawer-title', tabindex: '-1' }, icon('events'), titleText, position),
        h('div', { class: 'btn-row' }, prev, next, full, close)),
      scroll));
  prev.addEventListener('click', () => onStep(-1));
  next.addEventListener('click', () => onStep(1));
  close.addEventListener('click', onRequestClose);
  full.addEventListener('click', onFull);
  // Esc arrives as "cancel": route it through the URL so back/forward agree.
  dialog.addEventListener('cancel', (e) => {
    e.preventDefault();
    onRequestClose();
  });
  dialog.addEventListener('click', (e) => { if (e.target === dialog) onRequestClose(); });
  document.body.appendChild(dialog);
  return {
    dialog, body, scroll,
    focusTitle: () => dialog.querySelector('#drawer-title')?.focus(),
    setNav({ index, count, id }) {
      prev.disabled = index <= 0;
      next.disabled = index < 0 || index >= count - 1;
      position.textContent = index >= 0 ? `${formatCount(index + 1)} of ${formatCount(count)}` : 'not in the loaded list';
      full.setAttribute('href', eventKeyHref(id));
    },
  };
}
