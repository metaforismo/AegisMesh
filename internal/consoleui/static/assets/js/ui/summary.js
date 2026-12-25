// The short summary, ready to paste. The writer adds a conclusion, sees the
// message as it will read, and copies it. Nothing is sent or stored.

import { h } from '../lib/dom.js';
import { toast } from './components.js';
import { icon } from './icons.js';

// `compose(conclusion)` returns the whole text.
export function openSummary({ compose, conclusion = '', from = '' }) {
  const area = h('textarea', { class: 'textarea', id: 'sum-own', name: 'conclusion', rows: 3, maxlength: 1200, 'aria-describedby': 'sum-hint', prop: { value: conclusion } });
  const text = h('textarea', { class: ['textarea', 'summary__text'], id: 'sum-text', rows: 12, readonly: true, spellcheck: 'false', prop: { value: compose(conclusion) } });
  const status = h('p', { class: 'field__hint', role: 'status' });
  const copy = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, icon('copy', { size: 'sm' }), 'Copy summary');
  const close = h('button', { class: 'btn', type: 'button' }, 'Close');
  const guard = h('div', { class: 'summary__guard', role: 'alert' });
  const dialog = h('dialog', { class: ['dialog', 'dialog--wide', 'summary'], 'aria-labelledby': 'sum-title' },
    h('div', { class: 'dialog__head' }, h('h2', { id: 'sum-title' }, 'Short summary')),
    h('div', { class: 'dialog__body' },
      h('div', { class: 'field' }, h('label', { class: 'field__label', for: 'sum-own' }, 'Your conclusion'), area,
        h('span', { class: 'field__hint', id: 'sum-hint' }, from || 'It goes first. Say what you make of it and what you will do next.')),
      h('div', { class: 'field' }, h('label', { class: 'field__label', for: 'sum-text' }, 'What you will paste'), text, status), guard),
    h('div', { class: 'dialog__foot' }, close, copy));
  area.addEventListener('input', () => { text.value = compose(area.value); status.textContent = ''; guard.replaceChildren(); });
  // What was typed is nowhere else: leaving with it asks once, in place.
  let copied = conclusion;
  const leave = (e) => {
    if (area.value.trim() === String(copied).trim() || guard.childNodes.length) return true;
    e?.preventDefault();
    const drop = h('button', { class: ['btn', 'btn--sm', 'btn--danger'], type: 'button' }, 'Close without it');
    const stay = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Keep writing');
    drop.addEventListener('click', () => dialog.close());
    stay.addEventListener('click', () => { guard.replaceChildren(); area.focus(); });
    guard.replaceChildren(h('span', null, 'What you wrote is not saved anywhere yet.'), stay, drop);
    stay.focus();
    return false;
  };
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text.value);
      copied = area.value;
      toast('ok', 'Summary copied.');
      dialog.close();
    } catch {
      text.focus();
      text.select();
      status.textContent = 'The browser did not allow the copy. The text is selected: copy it with your keyboard.';
    }
  });
  close.addEventListener('click', () => { if (leave()) dialog.close(); });
  dialog.addEventListener('cancel', leave);
  dialog.addEventListener('close', () => setTimeout(() => dialog.remove(), 220));
  document.body.appendChild(dialog);
  dialog.showModal();
  area.focus();
}
