// "Get the addresses" and its kin: the files of a scope behind one button, for
// a page's head or a toolbar. What the panel holds (ui/downloads.js) loads
// when someone reaches for it, so the first screen stays light.

import { h, mount } from '../lib/dom.js';
import { anchorPopover } from './components.js';
import { icon } from './icons.js';

let seq = 0;

// `opts` as for downloadActions(). Null for a role that may take nothing: the
// button would only lead to a refusal.
export function downloadMenu(ctx, { label = 'Export', ...opts }) {
  if (!ctx.can('evidence.export') && !(opts.report && ctx.can('reports.download'))) return null;
  const id = `export-${++seq}`;
  const btn = h('button', { class: 'btn', type: 'button', popovertarget: id }, icon('download', { size: 'sm' }), label);
  const pop = h('div', { class: ['menu', 'exportpop'], id, popover: 'auto', tabindex: '-1', role: 'group', 'aria-label': `${label}: files to download` }, h('p', { class: 'muted' }, 'Loading…'));
  const place = anchorPopover(pop, btn, { align: 'right' }).place;
  let filled = null;
  const fill = () => {
    filled ||= import('./downloads.js').then((m) => { mount(pop, m.downloadActions(ctx, opts)); }, () => {
      filled = null;
      mount(pop, h('p', null, 'The console server could not be reached. Close this and try again.'));
    });
    return filled;
  };
  btn.addEventListener('pointerenter', fill);
  btn.addEventListener('focus', fill);
  // Placed again once it has its full size.
  pop.addEventListener('beforetoggle', (e) => { if (e.newState === 'open') fill().then(() => place()); });
  return [btn, pop];
}
